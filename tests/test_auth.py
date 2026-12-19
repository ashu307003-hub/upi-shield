import asyncio
import hashlib
import re
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient
from fastapi import HTTPException
from sqlalchemy import create_engine, func, select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from backend.drive_storage import DriveStorageError
from backend.auth import (
    _email_mfa_code_hash,
    authenticate_analyst,
    begin_mfa_challenge,
    complete_mfa_challenge,
    consume_auth_rate_limit,
    find_analyst_by_session,
    hash_password,
    issue_password_reset_token,
    reset_analyst_password,
    verify_password,
)
from backend.db import (
    ActivityEvent,
    AuthRateLimitBucket,
    AnalystSession,
    AnalystUser,
    Base,
    DetectionRecord,
    MFAChallenge,
    PasswordResetToken,
    _migrate_mfa_challenge_columns,
    _migrate_detection_owner_column,
    _migrate_detection_storage_columns,
    _migrate_analyst_user_columns,
    close_connections,
    save_detection,
)
from backend.main import (
    FRONTEND_ORIGINS,
    _save_detection_with_storage,
    analyst_response,
    app,
    client_ip_address,
)
from backend.models import (
    AuthCredentials,
    MFACompletionRequest,
    LoginCredentials,
    PasswordResetCompletion,
    PasswordResetRequest,
)
from starlette.requests import Request


class PasswordTests(unittest.TestCase):
    def test_password_hash_verifies_without_storing_plaintext(self):
        password = "correct horse battery staple"
        encoded = hash_password(password)

        self.assertTrue(encoded.startswith("scrypt$"))
        self.assertNotIn(password, encoded)
        self.assertTrue(verify_password(password, encoded))
        self.assertFalse(verify_password("incorrect password", encoded))

    def test_credentials_normalize_email_and_require_long_password(self):
        credentials = AuthCredentials(
            email="  Analyst@Example.com ",
            password="a-strong-password",
            account_type="professional",
        )

        self.assertEqual(credentials.email, "analyst@example.com")
        with self.assertRaises(ValueError):
            AuthCredentials(
                email="analyst@example.com",
                password="short",
                account_type="professional",
            )
        with self.assertRaises(ValueError):
            PasswordResetCompletion(
                token="t" * 40,
                password="too-short",
            )

    def test_login_and_reset_identifiers_normalize_email_or_mobile(self):
        login = LoginCredentials(
            identifier=" +91 (98765) 43210 ",
            password="a-strong-password",
        )
        reset = PasswordResetRequest(email=" Analyst@Example.com ")

        self.assertEqual(login.identifier, "+919876543210")
        self.assertEqual(reset.identifier, "analyst@example.com")

    def test_mfa_completion_requires_six_numeric_digits(self):
        challenge = "c" * 54
        self.assertEqual(
            MFACompletionRequest(
                challenge_token=challenge,
                code="004219",
            ).code,
            "004219",
        )
        for code in ("12345", "1234567", "12a456"):
            with self.subTest(code=code), self.assertRaises(ValueError):
                MFACompletionRequest(challenge_token=challenge, code=code)


class DatabaseMigrationTests(unittest.TestCase):
    def test_existing_mfa_challenges_gain_email_code_hash_column(self):
        engine = create_engine("sqlite://")
        with engine.begin() as connection:
            connection.execute(
                text(
                    "CREATE TABLE mfa_challenges ("
                    "token_hash VARCHAR(64) PRIMARY KEY, user_id INTEGER, "
                    "purpose VARCHAR(16), client_type VARCHAR(8), "
                    "encrypted_secret TEXT, expires_at TIMESTAMP, used_at TIMESTAMP)"
                )
            )
            connection.execute(
                text(
                    "INSERT INTO mfa_challenges "
                    "(token_hash, user_id, purpose, client_type, expires_at) "
                    "VALUES ('challenge-hash', 1, 'login', 'web', CURRENT_TIMESTAMP)"
                )
            )

            _migrate_mfa_challenge_columns(connection)
            code_hash = connection.execute(
                text(
                    "SELECT code_hash FROM mfa_challenges "
                    "WHERE token_hash = 'challenge-hash'"
                )
            ).scalar_one()

        engine.dispose()
        self.assertIsNone(code_hash)

    def test_existing_analyst_accounts_remain_verified(self):
        engine = create_engine("sqlite://")
        with engine.begin() as connection:
            connection.execute(
                text(
                    "CREATE TABLE analyst_users ("
                    "id INTEGER PRIMARY KEY, email VARCHAR(254), "
                    "password_hash VARCHAR(256))"
                )
            )
            connection.execute(
                text(
                    "CREATE TABLE email_verification_tokens ("
                    "id INTEGER PRIMARY KEY, token_hash VARCHAR(64), "
                    "user_id INTEGER, expires_at TIMESTAMP)"
                )
            )
            connection.execute(
                text(
                    "CREATE TABLE analyst_sessions ("
                    "id INTEGER PRIMARY KEY, token_hash VARCHAR(64), "
                    "user_id INTEGER, expires_at TIMESTAMP)"
                )
            )
            connection.execute(
                text(
                    "INSERT INTO analyst_users (id, email, password_hash) "
                    "VALUES (1, 'existing@example.com', 'old-hash')"
                )
            )
            connection.execute(
                text(
                    "INSERT INTO analyst_sessions "
                    "(id, token_hash, user_id, expires_at) "
                    "VALUES (1, 'old-session', 1, CURRENT_TIMESTAMP)"
                )
            )

            _migrate_analyst_user_columns(connection)
            verified = connection.execute(
                text("SELECT is_verified FROM analyst_users WHERE id = 1")
            ).scalar_one()
            account_type = connection.execute(
                text("SELECT account_type FROM analyst_users WHERE id = 1")
            ).scalar_one()
            mfa_secret = connection.execute(
                text("SELECT mfa_secret_encrypted FROM analyst_users WHERE id = 1")
            ).scalar_one()
            old_sessions = connection.execute(
                text("SELECT COUNT(*) FROM analyst_sessions")
            ).scalar_one()
            connection.execute(
                text(
                    "INSERT INTO analyst_sessions "
                    "(id, token_hash, user_id, expires_at) "
                    "VALUES (2, 'new-session', 1, CURRENT_TIMESTAMP)"
                )
            )
            _migrate_analyst_user_columns(connection)
            later_sessions = connection.execute(
                text("SELECT COUNT(*) FROM analyst_sessions")
            ).scalar_one()

        engine.dispose()
        self.assertTrue(verified)
        self.assertEqual(account_type, "professional")
        self.assertIsNone(mfa_secret)
        self.assertEqual(old_sessions, 0)
        self.assertEqual(later_sessions, 1)

    def test_legacy_detection_rows_remain_unowned_for_admin_only_access(self):
        engine = create_engine("sqlite://")
        with engine.begin() as connection:
            connection.execute(
                text("CREATE TABLE analyst_users (id INTEGER PRIMARY KEY)")
            )
            connection.execute(
                text(
                    "CREATE TABLE detections ("
                    "id INTEGER PRIMARY KEY, url VARCHAR(2048))"
                )
            )
            connection.execute(
                text(
                    "INSERT INTO detections (id, url) "
                    "VALUES (1, 'https://legacy.example')"
                )
            )

            _migrate_detection_owner_column(connection)
            owner_id = connection.execute(
                text("SELECT owner_id FROM detections WHERE id = 1")
            ).scalar_one()

        engine.dispose()
        self.assertIsNone(owner_id)

    def test_legacy_detection_rows_gain_optional_drive_file_id(self):
        engine = create_engine("sqlite://")
        with engine.begin() as connection:
            connection.execute(
                text(
                    "CREATE TABLE detections ("
                    "id INTEGER PRIMARY KEY, screenshot VARCHAR(2048))"
                )
            )
            connection.execute(
                text(
                    "INSERT INTO detections (id, screenshot) "
                    "VALUES (1, 'data/captures/legacy.png')"
                )
            )

            _migrate_detection_storage_columns(connection)
            drive_id = connection.execute(
                text("SELECT screenshot_drive_id FROM detections WHERE id = 1")
            ).scalar_one()

        engine.dispose()
        self.assertIsNone(drive_id)


class PasswordResetServiceTests(unittest.TestCase):
    def setUp(self):
        self.engine = create_async_engine("sqlite+aiosqlite://")
        self.session_factory = async_sessionmaker(
            self.engine,
            expire_on_commit=False,
        )

        async def create_tables():
            async with self.engine.begin() as connection:
                await connection.run_sync(
                    lambda sync_connection: Base.metadata.create_all(
                        sync_connection,
                        tables=[
                            AnalystUser.__table__,
                            PasswordResetToken.__table__,
                            AnalystSession.__table__,
                            ActivityEvent.__table__,
                        ],
                    )
                )

        asyncio.run(create_tables())

    def tearDown(self):
        asyncio.run(self.engine.dispose())

    def test_authentication_supports_mobile_number_and_rejects_ambiguous_numbers(self):
        async def run_test():
            mobile_number = "+919876543210"
            async with self.session_factory() as session:
                session.add(
                    AnalystUser(
                        email="mobile@example.com",
                        mobile_number=mobile_number,
                        password_hash=hash_password("a-strong-password"),
                        is_verified=True,
                    )
                )
                await session.commit()

            with patch("backend.auth.session_factory", self.session_factory):
                user = await authenticate_analyst(
                    mobile_number,
                    "a-strong-password",
                )

            self.assertEqual(user.email, "mobile@example.com")

            async with self.session_factory() as session:
                session.add(
                    AnalystUser(
                        email="second@example.com",
                        mobile_number=mobile_number,
                        password_hash=hash_password("another-strong-password"),
                        is_verified=True,
                    )
                )
                await session.commit()

            with patch("backend.auth.session_factory", self.session_factory):
                with self.assertRaisesRegex(ValueError, "multiple accounts"):
                    await authenticate_analyst(
                        mobile_number,
                        "a-strong-password",
                    )

        asyncio.run(run_test())

    def test_reset_token_is_hashed_expiring_and_rate_limited(self):
        async def run_test():
            async with self.session_factory() as session:
                user = AnalystUser(
                    email="reset@example.com",
                    password_hash=hash_password("old-strong-password"),
                    is_verified=True,
                )
                session.add(user)
                await session.commit()

            with patch("backend.auth.session_factory", self.session_factory):
                token = await issue_password_reset_token(
                    user,
                    minimum_interval_seconds=60,
                )
                throttled_token = await issue_password_reset_token(
                    user,
                    minimum_interval_seconds=60,
                )

            self.assertIsNotNone(token)
            self.assertIsNone(throttled_token)
            async with self.session_factory() as session:
                reset_token = (
                    await session.execute(select(PasswordResetToken))
                ).scalar_one()
                self.assertEqual(
                    reset_token.token_hash,
                    hashlib.sha256(token.encode("utf-8")).hexdigest(),
                )
                self.assertNotEqual(reset_token.token_hash, token)
                expires_at = reset_token.expires_at
                if expires_at.tzinfo is None:
                    expires_at = expires_at.replace(tzinfo=timezone.utc)
                self.assertGreater(
                    expires_at,
                    datetime.now(timezone.utc),
                )

        asyncio.run(run_test())

    def test_reset_changes_password_consumes_token_and_revokes_sessions(self):
        async def run_test():
            raw_token = "one-time-reset-token"
            async with self.session_factory() as session:
                user = AnalystUser(
                    email="reset@example.com",
                    password_hash=hash_password("old-strong-password"),
                    is_verified=True,
                )
                session.add(user)
                await session.flush()
                session.add_all(
                    [
                        PasswordResetToken(
                            token_hash=hashlib.sha256(
                                raw_token.encode("utf-8")
                            ).hexdigest(),
                            user_id=user.id,
                            expires_at=datetime.now(timezone.utc)
                            + timedelta(minutes=30),
                        ),
                        AnalystSession(
                            token_hash="s" * 64,
                            user_id=user.id,
                            expires_at=datetime.now(timezone.utc)
                            + timedelta(days=1),
                        ),
                    ]
                )
                await session.commit()
                user_id = user.id

            with patch("backend.auth.session_factory", self.session_factory):
                reset = await reset_analyst_password(
                    raw_token,
                    "new-strong-password",
                )
                reused = await reset_analyst_password(
                    raw_token,
                    "another-strong-password",
                )

            self.assertTrue(reset)
            self.assertFalse(reused)
            async with self.session_factory() as session:
                user = await session.get(AnalystUser, user_id)
                self.assertTrue(
                    verify_password("new-strong-password", user.password_hash)
                )
                self.assertFalse(
                    verify_password("old-strong-password", user.password_hash)
                )
                self.assertEqual(
                    await session.scalar(
                        select(func.count()).select_from(PasswordResetToken)
                    ),
                    0,
                )
                self.assertEqual(
                    await session.scalar(
                        select(func.count()).select_from(AnalystSession)
                    ),
                    0,
                )
                self.assertEqual(
                    await session.scalar(
                        select(func.count())
                        .select_from(ActivityEvent)
                        .where(ActivityEvent.event_type == "password_reset")
                    ),
                    1,
                )

        asyncio.run(run_test())

    def test_expired_reset_token_cannot_change_password(self):
        async def run_test():
            raw_token = "expired-reset-token"
            async with self.session_factory() as session:
                user = AnalystUser(
                    email="reset@example.com",
                    password_hash=hash_password("old-strong-password"),
                    is_verified=True,
                )
                session.add(user)
                await session.flush()
                session.add(
                    PasswordResetToken(
                        token_hash=hashlib.sha256(
                            raw_token.encode("utf-8")
                        ).hexdigest(),
                        user_id=user.id,
                        expires_at=datetime.now(timezone.utc)
                        - timedelta(minutes=1),
                    )
                )
                await session.commit()
                user_id = user.id

            with patch("backend.auth.session_factory", self.session_factory):
                reset = await reset_analyst_password(
                    raw_token,
                    "new-strong-password",
                )

            self.assertFalse(reset)
            async with self.session_factory() as session:
                user = await session.get(AnalystUser, user_id)
                self.assertTrue(
                    verify_password("old-strong-password", user.password_hash)
                )

        asyncio.run(run_test())


class DetectionOwnershipTests(unittest.TestCase):
    def setUp(self):
        self.engine = create_async_engine("sqlite+aiosqlite://")
        self.session_factory = async_sessionmaker(
            self.engine,
            expire_on_commit=False,
        )

        async def create_data():
            async with self.engine.begin() as connection:
                await connection.run_sync(
                    lambda sync_connection: Base.metadata.create_all(
                        sync_connection,
                        tables=[AnalystUser.__table__, DetectionRecord.__table__],
                    )
                )
            async with self.session_factory() as session:
                session.add_all(
                    [
                        AnalystUser(
                            id=11,
                            email="one@example.com",
                            password_hash="scrypt",
                        ),
                        AnalystUser(
                            id=12,
                            email="two@example.com",
                            password_hash="scrypt",
                        ),
                    ]
                )
                await session.flush()
                session.add_all(
                    [
                        DetectionRecord(
                            owner_id=11,
                            url="https://one.example",
                            score=0.9,
                            verdict="phishing",
                            screenshot="data/captures/one.png",
                            screenshot_drive_id="drive_file_one",
                            dom="data/captures/one.html",
                        ),
                        DetectionRecord(
                            owner_id=12,
                            url="https://two.example",
                            score=0.8,
                            verdict="suspicious",
                            screenshot="data/captures/two.png",
                            dom="data/captures/two.html",
                        ),
                        DetectionRecord(
                            url="https://legacy.example",
                            score=0.7,
                            verdict="phishing",
                            screenshot="data/captures/legacy.png",
                            dom="data/captures/legacy.html",
                        ),
                    ]
                )
                await session.commit()

        asyncio.run(create_data())
        self.client = TestClient(app)

    def tearDown(self):
        self.client.close()
        asyncio.run(self.engine.dispose())

    def test_detection_queue_is_private_and_admin_sees_legacy_rows(self):
        analyst = SimpleNamespace(
            id=11,
            email="one@example.com",
            full_name="Analyst One",
        )
        admin = SimpleNamespace(id=99, email="upisheild03@gmail.com")
        settings = SimpleNamespace(
            admin_api_key="",
        )
        with (
            patch("backend.main.session_factory", self.session_factory),
            patch("backend.main.get_settings", return_value=settings),
            patch("backend.main.get_current_user", new_callable=AsyncMock) as current,
        ):
            current.return_value = analyst
            private_response = self.client.get(
                "/detections",
                cookies={"upi_shield_session": "analyst-session"},
            )
            current.return_value = admin
            admin_response = self.client.get(
                "/detections",
                cookies={"upi_shield_session": "admin-session"},
            )

        self.assertEqual(private_response.status_code, 200)
        self.assertEqual(
            [item["url"] for item in private_response.json()],
            ["https://one.example"],
        )
        self.assertEqual(admin_response.status_code, 200)
        self.assertEqual(
            {item["url"] for item in admin_response.json()},
            {
                "https://one.example",
                "https://two.example",
                "https://legacy.example",
            },
        )

    def test_detection_detail_returns_not_found_for_other_owner_and_legacy(self):
        analyst = SimpleNamespace(id=11, email="one@example.com")
        with (
            patch("backend.main.session_factory", self.session_factory),
            patch(
                "backend.main.get_settings",
                return_value=SimpleNamespace(
                    admin_api_key="",
                ),
            ),
            patch(
                "backend.main.get_current_user",
                new_callable=AsyncMock,
                return_value=analyst,
            ),
        ):
            own_response = self.client.get(
                "/detections/1",
                cookies={"upi_shield_session": "analyst-session"},
            )
            other_response = self.client.get(
                "/detections/2",
                cookies={"upi_shield_session": "analyst-session"},
            )
            legacy_response = self.client.get(
                "/detections/3",
                cookies={"upi_shield_session": "analyst-session"},
            )

        self.assertEqual(own_response.status_code, 200)
        self.assertEqual(other_response.status_code, 404)
        self.assertEqual(legacy_response.status_code, 404)

    def test_screenshot_endpoint_proxies_private_drive_image_for_owner(self):
        analyst = SimpleNamespace(id=11, email="one@example.com")
        with (
            patch("backend.main.session_factory", self.session_factory),
            patch(
                "backend.main.get_settings",
                return_value=SimpleNamespace(
                    admin_api_key="",
                ),
            ),
            patch(
                "backend.main.get_current_user",
                new_callable=AsyncMock,
                return_value=analyst,
            ),
            patch(
                "backend.main.download_screenshot",
                new_callable=AsyncMock,
                return_value=b"\x89PNG-image",
            ) as download,
        ):
            own_response = self.client.get(
                "/detections/1/screenshot",
                cookies={"upi_shield_session": "analyst-session"},
            )
            other_response = self.client.get(
                "/detections/2/screenshot",
                cookies={"upi_shield_session": "analyst-session"},
            )

        self.assertEqual(own_response.status_code, 200)
        self.assertEqual(own_response.content, b"\x89PNG-image")
        self.assertEqual(own_response.headers["content-type"], "image/png")
        self.assertEqual(other_response.status_code, 404)
        download.assert_awaited_once_with("drive_file_one")

    def test_new_detection_persists_owner_association(self):
        async def run_test():
            async with self.session_factory() as session:
                record = await save_detection(
                    session,
                    {
                        "url": "https://created.example",
                        "score": 0.4,
                        "verdict": "suspicious",
                    },
                    "data/captures/created.png",
                    "data/captures/created.html",
                    owner_id=11,
                    screenshot_drive_id="drive_file_created",
                )
                self.assertEqual(record.owner_id, 11)
                self.assertEqual(record.screenshot_drive_id, "drive_file_created")

        asyncio.run(run_test())

    def test_save_detection_flushes_id_without_committing_when_requested(self):
        async def run_test():
            async with self.session_factory() as session:
                record = await save_detection(
                    session,
                    {
                        "url": "https://created.example",
                        "score": 0.4,
                        "verdict": "suspicious",
                    },
                    "data/captures/created.png",
                    "data/captures/created.html",
                    commit=False,
                )
                self.assertIsNotNone(record.id)
                await session.rollback()

        asyncio.run(run_test())

    def test_detection_screenshot_upload_uses_detection_id_filename(self):
        async def run_test():
            session = SimpleNamespace(
                commit=AsyncMock(),
                refresh=AsyncMock(),
                rollback=AsyncMock(),
            )
            record = SimpleNamespace(id=42, screenshot_drive_id=None)
            result = {
                "url": "https://created.example",
                "score": 0.4,
                "verdict": "suspicious",
            }
            screenshot = "data/captures/created.png"
            dom = "data/captures/created.html"
            with (
                patch(
                    "backend.main.save_detection",
                    new_callable=AsyncMock,
                    return_value=record,
                ) as persist,
                patch(
                    "backend.main.upload_screenshot",
                    new_callable=AsyncMock,
                    return_value="drive-file-id",
                ) as upload,
            ):
                saved = await _save_detection_with_storage(
                    session,
                    result,
                    screenshot,
                    dom,
                    owner_id=11,
                )

            self.assertIs(saved, record)
            self.assertEqual(record.screenshot_drive_id, "drive-file-id")
            persist.assert_awaited_once_with(
                session,
                result,
                screenshot,
                dom,
                owner_id=11,
                screenshot_drive_id=None,
                commit=False,
            )
            upload.assert_awaited_once_with(screenshot, detection_id=42)
            session.commit.assert_awaited_once()
            session.refresh.assert_awaited_once_with(record)

        asyncio.run(run_test())

    def test_detection_storage_failure_rolls_back_uncommitted_record(self):
        async def run_test():
            session = SimpleNamespace(
                commit=AsyncMock(),
                refresh=AsyncMock(),
                rollback=AsyncMock(),
            )
            with (
                patch(
                    "backend.main.save_detection",
                    new_callable=AsyncMock,
                    return_value=SimpleNamespace(id=42, screenshot_drive_id=None),
                ),
                patch(
                    "backend.main.upload_screenshot",
                    new_callable=AsyncMock,
                    side_effect=DriveStorageError("Drive unavailable"),
                ),
            ):
                with self.assertRaises(HTTPException) as raised:
                    await _save_detection_with_storage(
                        session,
                        {
                            "url": "https://created.example",
                            "score": 0.4,
                            "verdict": "suspicious",
                        },
                        "data/captures/created.png",
                        "data/captures/created.html",
                    )

            self.assertEqual(raised.exception.status_code, 503)
            session.rollback.assert_awaited_once()
            session.commit.assert_not_awaited()

        asyncio.run(run_test())

    def test_mobile_dashboard_and_report_use_private_detection_scope(self):
        analyst = SimpleNamespace(
            id=11,
            email="one@example.com",
            full_name="Analyst One",
        )
        settings = SimpleNamespace(
            admin_api_key="",
        )
        with (
            patch("backend.main.session_factory", self.session_factory),
            patch("backend.main.get_settings", return_value=settings),
            patch(
                "backend.main.find_analyst_by_session",
                new_callable=AsyncMock,
                return_value=analyst,
            ),
            patch("backend.main.create_report", return_value=b"report") as create_report,
        ):
            cookies = {"upi_shield_session": "analyst-session"}
            dashboard = self.client.get("/mobile/dashboard", cookies=cookies)
            report = self.client.get("/reports?section=checks", cookies=cookies)

        self.assertEqual(dashboard.status_code, 200)
        self.assertEqual(dashboard.json()["totals"]["detections"], 1)
        self.assertEqual(
            [item["url"] for item in dashboard.json()["recent"]],
            ["https://one.example"],
        )
        self.assertEqual(report.status_code, 200)
        report_text = create_report.call_args.args[1]
        self.assertIn("https://one.example", report_text)
        self.assertNotIn("https://two.example", report_text)
        self.assertNotIn("https://legacy.example", report_text)

    def test_graph_routes_are_not_exposed(self):
        self.assertEqual(self.client.get("/graph").status_code, 404)
        self.assertEqual(self.client.get("/graph/clusters").status_code, 404)
        self.assertEqual(
            self.client.post(
                "/graph/observations",
                json={"domain": "example.test"},
            ).status_code,
            404,
        )


class MFASecurityServiceTests(unittest.TestCase):
    def setUp(self):
        self.engine = create_async_engine("sqlite+aiosqlite://")
        self.session_factory = async_sessionmaker(
            self.engine,
            expire_on_commit=False,
        )

        async def create_tables():
            async with self.engine.begin() as connection:
                await connection.run_sync(Base.metadata.create_all)

        asyncio.run(create_tables())

    def tearDown(self):
        asyncio.run(self.engine.dispose())

    def test_email_code_is_hashed_short_lived_and_single_use(self):
        async def run_test():
            settings = SimpleNamespace(mfa_encryption_key="x" * 64)
            with (
                patch("backend.auth.session_factory", self.session_factory),
                patch("backend.auth.get_settings", return_value=settings),
                patch("backend.auth.send_email", new_callable=AsyncMock) as send_email,
            ):
                async with self.session_factory() as session:
                    user = AnalystUser(
                        email="mfa@example.com",
                        password_hash=hash_password("a-strong-password"),
                        is_verified=True,
                    )
                    session.add(user)
                    await session.commit()
                    user_id = user.id

                challenge = await begin_mfa_challenge(user, "mobile")
                self.assertEqual(
                    set(challenge),
                    {"mfa_required", "challenge_token"},
                )
                self.assertTrue(challenge["mfa_required"])
                send_email.assert_awaited_once()
                self.assertEqual(send_email.await_args.args[0], user.email)
                code_match = re.search(
                    r"Your sign-in code is ([0-9]{6})",
                    send_email.await_args.args[2],
                )
                if code_match is None:
                    self.fail("Email did not contain a six-digit sign-in code.")
                code = code_match.group(1)

                async with self.session_factory() as session:
                    stored_challenge = await session.get(
                        MFAChallenge,
                        hashlib.sha256(
                            challenge["challenge_token"].encode("utf-8")
                        ).hexdigest(),
                    )
                    self.assertEqual(stored_challenge.purpose, "email_login")
                    self.assertNotEqual(stored_challenge.code_hash, code)
                    self.assertEqual(
                        stored_challenge.code_hash,
                        _email_mfa_code_hash(
                            stored_challenge.token_hash,
                            code,
                        ),
                    )

                wrong_code = "000000" if code != "000000" else "000001"
                self.assertIsNone(
                    await complete_mfa_challenge(
                        challenge["challenge_token"],
                        wrong_code,
                        "mobile",
                    )
                )
                login = await complete_mfa_challenge(
                    challenge["challenge_token"],
                    code,
                    "mobile",
                )
                self.assertEqual(login["user"].id, user_id)
                self.assertEqual(login["purpose"], "login")
                self.assertIsNone(
                    await complete_mfa_challenge(
                        challenge["challenge_token"],
                        code,
                        "mobile",
                    )
                )

                async with self.session_factory() as session:
                    stored_challenge = await session.get(
                        MFAChallenge,
                        hashlib.sha256(
                            challenge["challenge_token"].encode("utf-8")
                        ).hexdigest(),
                    )
                    self.assertIsNotNone(stored_challenge.used_at)
                    self.assertIsNone(stored_challenge.code_hash)

                expired_challenge = await begin_mfa_challenge(user, "mobile")
                expired_code_match = re.search(
                    r"Your sign-in code is ([0-9]{6})",
                    send_email.await_args_list[-1].args[2],
                )
                if expired_code_match is None:
                    self.fail("Email did not contain a six-digit sign-in code.")
                expired_code = expired_code_match.group(1)
                async with self.session_factory() as session:
                    stored_challenge = await session.get(
                        MFAChallenge,
                        hashlib.sha256(
                            expired_challenge["challenge_token"].encode("utf-8")
                        ).hexdigest(),
                    )
                    stored_challenge.expires_at = (
                        datetime.now(timezone.utc) - timedelta(seconds=1)
                    )
                    await session.commit()
                self.assertIsNone(
                    await complete_mfa_challenge(
                        expired_challenge["challenge_token"],
                        expired_code,
                        "mobile",
                    )
                )

        asyncio.run(run_test())

    def test_email_delivery_failure_removes_unusable_challenge(self):
        async def run_test():
            settings = SimpleNamespace(mfa_encryption_key="x" * 64)
            with (
                patch("backend.auth.session_factory", self.session_factory),
                patch("backend.auth.get_settings", return_value=settings),
                patch(
                    "backend.auth.send_email",
                    new_callable=AsyncMock,
                    side_effect=RuntimeError("provider unavailable"),
                ),
            ):
                async with self.session_factory() as session:
                    user = AnalystUser(
                        email="mfa@example.com",
                        password_hash=hash_password("a-strong-password"),
                        is_verified=True,
                    )
                    session.add(user)
                    await session.commit()

                with self.assertRaisesRegex(
                    RuntimeError,
                    "Could not send the email sign-in code",
                ):
                    await begin_mfa_challenge(user, "web")

                async with self.session_factory() as session:
                    challenges = (
                        await session.execute(select(MFAChallenge))
                    ).scalars().all()
                self.assertEqual(challenges, [])

        asyncio.run(run_test())

    def test_legacy_authenticator_challenges_cannot_complete_email_mfa(self):
        async def run_test():
            with patch("backend.auth.session_factory", self.session_factory):
                async with self.session_factory() as session:
                    user = AnalystUser(
                        email="legacy@example.com",
                        password_hash=hash_password("a-strong-password"),
                        is_verified=True,
                    )
                    session.add(user)
                    await session.flush()
                    token = "legacy-challenge-token"
                    session.add(
                        MFAChallenge(
                            token_hash=hashlib.sha256(
                                token.encode("utf-8")
                            ).hexdigest(),
                            user_id=user.id,
                            purpose="login",
                            client_type="web",
                            expires_at=datetime.now(timezone.utc)
                            + timedelta(minutes=5),
                        )
                    )
                    await session.commit()

                self.assertIsNone(
                    await complete_mfa_challenge(token, "123456", "web")
                )

        asyncio.run(run_test())

    def test_email_mfa_session_is_valid_without_legacy_totp_secret(self):
        async def run_test():
            token = "session-without-totp-secret"
            with patch("backend.auth.session_factory", self.session_factory):
                async with self.session_factory() as session:
                    user = AnalystUser(
                        email="email-mfa@example.com",
                        password_hash=hash_password("a-strong-password"),
                        is_verified=True,
                    )
                    session.add(user)
                    await session.flush()
                    session.add(
                        AnalystSession(
                            token_hash=hashlib.sha256(
                                token.encode("utf-8")
                            ).hexdigest(),
                            user_id=user.id,
                            expires_at=datetime.now(timezone.utc)
                            + timedelta(days=1),
                        )
                    )
                    await session.commit()

                found = await find_analyst_by_session(token)

            self.assertIsNotNone(found)
            self.assertEqual(found.email, "email-mfa@example.com")
            self.assertIsNone(found.mfa_secret_encrypted)

        asyncio.run(run_test())

    def test_database_rate_limit_returns_retry_after_at_boundary(self):
        async def run_test():
            with (
                patch("backend.auth.session_factory", self.session_factory),
                patch(
                    "backend.auth.get_settings",
                    return_value=SimpleNamespace(
                        mfa_encryption_key="x" * 64
                    ),
                ),
            ):
                first = await consume_auth_rate_limit(
                    "login:ip",
                    "198.51.100.4",
                    limit=2,
                    window_seconds=60,
                )
                second = await consume_auth_rate_limit(
                    "login:ip",
                    "198.51.100.4",
                    limit=2,
                    window_seconds=60,
                )
                blocked = await consume_auth_rate_limit(
                    "login:ip",
                    "198.51.100.4",
                    limit=2,
                    window_seconds=60,
                )
                async with self.session_factory() as session:
                    bucket = (
                        await session.execute(select(AuthRateLimitBucket))
                    ).scalar_one()

            self.assertEqual(first, 0)
            self.assertEqual(second, 0)
            self.assertGreater(blocked, 0)
            self.assertNotIn("198.51.100.4", bucket.key_hash)
            self.assertEqual(len(bucket.key_hash), 64)

        asyncio.run(run_test())


class AuthenticationRouteTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)
        self.rate_limit_patch = patch(
            "backend.main.enforce_auth_rate_limit",
            new_callable=AsyncMock,
        )
        self.rate_limit_patch.start()
        self.addCleanup(self.rate_limit_patch.stop)
        self.mfa_challenge_patch = patch(
            "backend.main.begin_mfa_challenge",
            new_callable=AsyncMock,
            return_value={
                "mfa_required": True,
                "challenge_token": "c" * 54,
            },
        )
        self.mfa_challenge_patch.start()
        self.addCleanup(self.mfa_challenge_patch.stop)

    def tearDown(self):
        self.client.close()

    @classmethod
    def tearDownClass(cls):
        asyncio.run(close_connections())

    def test_register_sends_confirmation_without_creating_session(self):
        user = SimpleNamespace(
            id=7,
            email="analyst@example.com",
            full_name="Analyst One",
        )
        with (
            patch(
                "backend.main.create_analyst",
                new_callable=AsyncMock,
                return_value=user,
            ) as create_user,
            patch("backend.main.issue_verification_token", new_callable=AsyncMock, return_value="verification-token"),
            patch("backend.main.send_email", new_callable=AsyncMock) as send_email,
            patch(
                "backend.main.create_session",
                new_callable=AsyncMock,
                return_value="mobile-session",
            ) as create_session,
        ):
            response = self.client.post(
                "/auth/register",
                headers={"Origin": "http://localhost:3000"},
                json={
                    "full_name": "Analyst One",
                    "mobile_number": "+919876543210",
                    "email": "analyst@example.com",
                    "password": "a-strong-password",
                },
            )

        self.assertEqual(response.status_code, 202)
        self.assertEqual(response.json()["email"], user.email)
        self.assertIn("confirmation link", response.json()["message"])
        self.assertEqual(create_user.await_args.kwargs["account_type"], "professional")
        self.assertIsNone(create_user.await_args.kwargs["employer"])
        send_email.assert_awaited_once()
        create_session.assert_not_awaited()

    def test_register_requires_name_and_country_coded_mobile_number(self):
        response = self.client.post(
            "/auth/register",
            headers={"Origin": "http://localhost:3000"},
            json={
                "email": "analyst@example.com",
                "password": "a-strong-password",
                "account_type": "professional",
            },
        )
        self.assertEqual(response.status_code, 422)

    def test_mobile_registration_accepts_basic_account_details_without_origin(self):
        user = SimpleNamespace(
            id=9,
            email="mobile@example.com",
            full_name="Mobile Analyst",
        )
        with (
            patch(
                "backend.main.create_analyst",
                new_callable=AsyncMock,
                return_value=user,
            ) as create_user,
            patch(
                "backend.main.issue_verification_token",
                new_callable=AsyncMock,
                return_value="verification-token",
            ),
            patch("backend.main.send_email", new_callable=AsyncMock),
        ):
            response = self.client.post(
                "/mobile/auth/register",
                json={
                    "full_name": "Mobile Analyst",
                    "mobile_number": "+919876543210",
                    "email": "mobile@example.com",
                    "password": "a-strong-password",
                },
            )

        self.assertEqual(response.status_code, 202)
        self.assertEqual(create_user.await_args.kwargs["account_type"], "professional")
        self.assertIsNone(create_user.await_args.kwargs["institution"])

    def test_student_registration_does_not_require_profile_details_or_id_card(self):
        user = SimpleNamespace(
            id=10,
            email="student@example.com",
            full_name="Student One",
        )
        with (
            patch(
                "backend.main.create_analyst",
                new_callable=AsyncMock,
                return_value=user,
            ),
            patch(
                "backend.main.issue_verification_token",
                new_callable=AsyncMock,
                return_value="verification-token",
            ),
            patch("backend.main.send_email", new_callable=AsyncMock),
        ):
            response = self.client.post(
                "/auth/register",
                headers={"Origin": "http://localhost:3000"},
                json={
                    "full_name": "Student One",
                    "mobile_number": "+919876543210",
                    "email": "student@example.com",
                    "password": "a-strong-password",
                    "account_type": "student",
                },
            )

        self.assertEqual(response.status_code, 202)

    def test_student_registration_stores_the_uploaded_card_privately(self):
        user = SimpleNamespace(
            id=8,
            email="student@example.com",
            full_name="Student One",
        )
        with tempfile.TemporaryDirectory() as upload_directory:
            with (
                patch(
                    "backend.main.PRIVATE_ID_DIRECTORY",
                    Path(upload_directory),
                ),
                patch(
                    "backend.main.create_analyst",
                    new_callable=AsyncMock,
                    return_value=user,
                ) as create_user,
                patch(
                    "backend.main.issue_verification_token",
                    new_callable=AsyncMock,
                    return_value="verification-token",
                ),
                patch("backend.main.send_email", new_callable=AsyncMock),
                patch(
                    "backend.main.get_current_user",
                    new_callable=AsyncMock,
                    return_value=user,
                ),
            ):
                response = self.client.post(
                    "/auth/register",
                    headers={"Origin": "http://localhost:3000"},
                    data={
                        "full_name": "Student One",
                        "mobile_number": "+919876543210",
                        "email": "student@example.com",
                        "password": "a-strong-password",
                        "account_type": "student",
                        "academic_session": "2026-2027",
                        "institution": "Example University",
                        "department": "Computer Science",
                        "course": "BSc",
                        "study_year": "2nd year",
                    },
                    files={
                        "student_id_card": (
                            "student-id.pdf",
                            b"%PDF-1.7 private student card",
                            "application/pdf",
                        )
                    },
                )

                stored_name = create_user.await_args.kwargs["student_id_document"]
                stored_file = Path(upload_directory) / stored_name
                self.assertTrue(stored_file.is_file())
                self.assertEqual(
                    stored_file.read_bytes(),
                    b"%PDF-1.7 private student card",
                )
                user.student_id_document = stored_name
                download = self.client.get("/auth/profile/student-id-card")
                self.assertEqual(download.status_code, 200)
                self.assertEqual(
                    download.content,
                    b"%PDF-1.7 private student card",
                )
                self.assertEqual(download.headers["cache-control"], "private, no-store")

        self.assertEqual(response.status_code, 202)

        response = self.client.post(
            "/auth/register",
            headers={"Origin": "http://localhost:3000"},
            json={
                "full_name": "Analyst One",
                "mobile_number": "9876543210",
                "email": "analyst@example.com",
                "password": "a-strong-password",
                "account_type": "professional",
            },
        )
        self.assertEqual(response.status_code, 422)

    def test_password_login_returns_email_code_challenge_without_session(self):
        user = SimpleNamespace(
            id=7,
            email="analyst@example.com",
            full_name="Analyst One",
        )
        with (
            patch(
                "backend.main.authenticate_analyst",
                new_callable=AsyncMock,
                return_value=user,
            ),
            patch(
                "backend.main.begin_mfa_challenge",
                new_callable=AsyncMock,
                return_value={
                    "mfa_required": True,
                    "challenge_token": "c" * 54,
                },
            ) as begin_mfa,
            patch("backend.main.send_email", new_callable=AsyncMock) as send_email,
            patch("backend.main.record_login", new_callable=AsyncMock) as record_login,
            patch(
                "backend.main.create_session",
                new_callable=AsyncMock,
                return_value="mobile-session",
            ) as create_session,
        ):
            response = self.client.post(
                "/auth/login",
                headers={
                    "Origin": "http://localhost:3000",
                    "X-Forwarded-For": "203.0.113.42",
                },
                json={
                    "email": "analyst@example.com",
                    "password": "a-strong-password",
                    "account_type": "professional",
                },
            )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["mfa_required"], True)
        self.assertEqual(response.json()["challenge_token"], "c" * 54)
        self.assertNotIn("upi_shield_session", response.cookies)
        begin_mfa.assert_awaited_once_with(user, "web")
        send_email.assert_not_awaited()
        record_login.assert_not_awaited()
        create_session.assert_not_awaited()

    def test_password_login_surfaces_email_code_delivery_failure(self):
        user = SimpleNamespace(
            id=7,
            email="analyst@example.com",
            full_name="Analyst One",
        )
        with (
            patch(
                "backend.main.authenticate_analyst",
                new_callable=AsyncMock,
                return_value=user,
            ),
            patch(
                "backend.main.begin_mfa_challenge",
                new_callable=AsyncMock,
                side_effect=RuntimeError("provider unavailable"),
            ),
        ):
            response = self.client.post(
                "/auth/login",
                headers={"Origin": "http://localhost:3000"},
                json={
                    "email": "analyst@example.com",
                    "password": "a-strong-password",
                },
            )

        self.assertEqual(response.status_code, 503)
        self.assertEqual(
            response.json()["detail"],
            "Could not send your sign-in code. Please try again later.",
        )

    def test_mobile_password_login_returns_email_code_challenge(self):
        user = SimpleNamespace(
            id=8,
            email="mobile@example.com",
            account_type="professional",
        )
        with (
            patch(
                "backend.main.authenticate_analyst",
                new_callable=AsyncMock,
                return_value=user,
            ) as authenticate,
            patch("backend.main.save_activity_event", new_callable=AsyncMock),
        ):
            response = self.client.post(
                "/mobile/auth/login",
                json={
                    "identifier": "+91 (98765) 43210",
                    "password": "a-strong-password",
                },
            )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["mfa_required"], True)
        self.assertEqual(response.json()["challenge_token"], "c" * 54)
        self.assertNotIn("session_token", response.json())
        self.assertNotIn("upi_shield_session", response.cookies)
        authenticate.assert_awaited_once_with(
            "+919876543210",
            "a-strong-password",
        )

    def test_mobile_email_code_completion_creates_session(self):
        user = SimpleNamespace(
            id=7,
            email="analyst@example.com",
            full_name="Analyst One",
        )
        login_result = {
            "purpose": "login",
            "client_type": "mobile",
            "user": user,
        }
        with (
            patch(
                "backend.main.complete_mfa_challenge",
                new_callable=AsyncMock,
                return_value=login_result,
            ) as complete_mfa,
            patch(
                "backend.main.create_session",
                new_callable=AsyncMock,
                return_value="mobile-session",
            ) as create_session,
            patch("backend.main.send_email", new_callable=AsyncMock),
            patch("backend.main.record_login", new_callable=AsyncMock),
        ):
            authenticated = self.client.post(
                "/auth/mfa/complete",
                json={"challenge_token": "c" * 54, "code": "123456"},
            )

        self.assertEqual(authenticated.status_code, 200)
        self.assertEqual(
            set(authenticated.json()),
            {"user", "session_token"},
        )
        self.assertNotIn("upi_shield_session", authenticated.cookies)
        complete_mfa.assert_awaited_once_with("c" * 54, "123456", "mobile")
        create_session.assert_awaited_once_with(user.id)

    def test_rate_limit_returns_429_and_retry_after(self):
        self.rate_limit_patch.stop()
        with (
            patch(
                "backend.main.consume_auth_rate_limit",
                new_callable=AsyncMock,
                side_effect=[0, 27],
            ),
            patch(
                "backend.main.authenticate_analyst",
                new_callable=AsyncMock,
            ) as authenticate,
        ):
            response = self.client.post(
                "/auth/login",
                headers={"Origin": "http://localhost:3000"},
                json={
                    "email": "analyst@example.com",
                    "password": "a-strong-password",
                    "account_type": "professional",
                },
            )

        self.assertEqual(response.status_code, 429)
        self.assertEqual(response.headers["retry-after"], "27")
        authenticate.assert_not_awaited()

    def test_cookie_authenticated_mutation_requires_trusted_origin(self):
        self.client.cookies.set("upi_shield_session", "valid-session")
        with patch(
            "backend.main.revoke_session",
            new_callable=AsyncMock,
        ) as revoke_session:
            response = self.client.post("/auth/logout", json={})
            untrusted_response = self.client.post(
                "/auth/logout",
                headers={"Origin": "https://untrusted.example"},
                json={},
            )

        self.assertEqual(response.status_code, 403)
        self.assertEqual(untrusted_response.status_code, 403)
        revoke_session.assert_not_awaited()

    def test_native_mobile_bearer_logout_does_not_require_browser_origin(self):
        user = SimpleNamespace(id=8)
        with (
            patch(
                "backend.main.find_analyst_by_session",
                new_callable=AsyncMock,
                return_value=user,
            ),
            patch("backend.main.revoke_session", new_callable=AsyncMock) as revoke,
            patch("backend.main.save_activity_event", new_callable=AsyncMock),
        ):
            response = self.client.post(
                "/mobile/auth/logout",
                headers={"Authorization": "Bearer native-session"},
            )

        self.assertEqual(response.status_code, 204)
        revoke.assert_awaited_once_with("native-session")

    def test_logout_revokes_session_and_expires_cookie(self):
        user = SimpleNamespace(id=7)
        self.client.cookies.set("upi_shield_session", "valid-session")
        with (
            patch(
                "backend.main.find_analyst_by_session",
                new_callable=AsyncMock,
                return_value=user,
            ),
            patch(
                "backend.main.revoke_session",
                new_callable=AsyncMock,
            ) as revoke_session,
            patch(
                "backend.main.save_activity_event",
                new_callable=AsyncMock,
            ) as save_event,
        ):
            response = self.client.post(
                "/auth/logout",
                headers={"Origin": "http://localhost:3000"},
                json={},
            )

        self.assertEqual(response.status_code, 204)
        self.assertIn("max-age=0", response.headers["set-cookie"].lower())
        revoke_session.assert_awaited_once_with("valid-session")
        save_event.assert_awaited_once_with("logout", user_id=7)

    def test_login_ip_uses_connection_address_not_forwarded_header(self):
        request = Request(
            {
                "type": "http",
                "asgi": {"version": "3.0"},
                "http_version": "1.1",
                "method": "POST",
                "scheme": "http",
                "path": "/auth/login",
                "raw_path": b"/auth/login",
                "query_string": b"",
                "root_path": "",
                "server": ("localhost", 8000),
                "client": ("198.51.100.27", 54321),
                "headers": [(b"x-forwarded-for", b"203.0.113.42")],
            }
        )

        self.assertEqual(client_ip_address(request), "198.51.100.27")

    def test_mfa_completion_sets_secure_cookie_behind_https_proxy(self):
        user = SimpleNamespace(
            id=7,
            email="analyst@example.com",
            full_name="Analyst One",
        )
        with (
            patch("backend.main.FRONTEND_ORIGINS", ("https://public.example",)),
            patch(
                "backend.main.complete_mfa_challenge",
                new_callable=AsyncMock,
                return_value={
                    "purpose": "login",
                    "client_type": "web",
                    "user": user,
                },
            ),
            patch(
                "backend.main.create_session",
                new_callable=AsyncMock,
                return_value="session-token",
            ),
            patch("backend.main.send_email", new_callable=AsyncMock),
            patch("backend.main.record_login", new_callable=AsyncMock),
        ):
            response = self.client.post(
                "/auth/mfa/complete",
                headers={
                    "Origin": "https://public.example",
                    "X-Forwarded-Proto": "https",
                },
                json={
                    "challenge_token": "c" * 54,
                    "code": "123456",
                },
            )

        self.assertEqual(response.status_code, 200)
        cookie = response.headers["set-cookie"].lower()
        self.assertIn("secure", cookie)
        self.assertIn("samesite=none", cookie)

    def test_login_rejects_invalid_credentials(self):
        with patch(
            "backend.main.authenticate_analyst",
            new_callable=AsyncMock,
            return_value=None,
        ), patch(
            "backend.main.save_activity_event",
            new_callable=AsyncMock,
        ):
            response = self.client.post(
                "/auth/login",
                headers={"Origin": "http://localhost:3000"},
                json={
                    "email": "analyst@example.com",
                    "password": "a-strong-password",
                    "account_type": "professional",
                },
            )

        self.assertEqual(response.status_code, 401)
        self.assertEqual(
            response.json()["detail"],
            "Invalid email or mobile number, or password",
        )

    def test_login_does_not_require_account_type_selection(self):
        user = SimpleNamespace(
            id=7,
            email="student@example.com",
            account_type="student",
        )
        routes = (
            (
                "/auth/login",
                {"Origin": "http://localhost:3000"},
                "analyst@example.com",
                "analyst@example.com",
            ),
            (
                "/mobile/auth/login",
                {},
                "+91 (98765) 43210",
                "+919876543210",
            ),
        )
        for path, headers, identifier, normalized_identifier in routes:
            with (
                patch(
                    "backend.main.authenticate_analyst",
                    new_callable=AsyncMock,
                    return_value=user,
                ) as authenticate,
                patch(
                    "backend.main.create_session",
                    new_callable=AsyncMock,
                ) as create_session,
            ):
                response = self.client.post(
                    path,
                    headers=headers,
                    json={
                        "identifier": identifier,
                        "password": "a-strong-password",
                    },
                )

            with self.subTest(path=path):
                self.assertEqual(response.status_code, 200)
                self.assertIn("mfa_required", response.json())
                authenticate.assert_awaited_once_with(
                    normalized_identifier,
                    "a-strong-password",
                )
                create_session.assert_not_awaited()

    def test_dashboard_evidence_requires_an_analyst_session(self):
        with patch(
            "backend.main.find_analyst_by_session",
            new_callable=AsyncMock,
            return_value=None,
        ):
            response = self.client.get("/artifacts/evidence.png")

        self.assertEqual(response.status_code, 401)

    def test_student_id_card_requires_an_analyst_session(self):
        with patch(
            "backend.main.find_analyst_by_session",
            new_callable=AsyncMock,
            return_value=None,
        ):
            response = self.client.get("/auth/profile/student-id-card")

        self.assertEqual(response.status_code, 401)

    def test_registration_rejects_untrusted_origins(self):
        with patch("backend.main.create_analyst", new_callable=AsyncMock) as create_user:
            response = self.client.post(
                "/auth/register",
                headers={"Origin": "https://untrusted.example"},
                json={
                    "full_name": "Analyst One",
                    "mobile_number": "+919876543210",
                    "email": "analyst@example.com",
                    "password": "a-strong-password",
                },
            )

        self.assertEqual(response.status_code, 403)
        create_user.assert_not_awaited()

    def test_dashboard_api_requires_an_analyst_session(self):
        with patch(
            "backend.main.find_analyst_by_session",
            new_callable=AsyncMock,
            return_value=None,
        ):
            response = self.client.get("/detections")

        self.assertEqual(response.status_code, 401)

    def test_current_analyst_requires_and_reads_session_cookie(self):
        user = SimpleNamespace(
            id=7,
            email="analyst@example.com",
            full_name="Analyst One",
            mobile_number="+919876543210",
            account_type="student",
            academic_session="2026-2027",
            institution="Example University",
            department="Computer Science",
            course="BSc",
            study_year="2nd year",
            student_id_document="private-card.pdf",
            employer="",
            job_title="",
            employment_type="",
            employee_id="",
            is_verified=True,
            created_at=None,
        )
        self.client.cookies.set("upi_shield_session", "valid-session")
        with patch(
            "backend.main.find_analyst_by_session",
            new_callable=AsyncMock,
            return_value=user,
        ) as find_user:
            response = self.client.get("/auth/me")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["user"]["id"], 7)
        self.assertEqual(response.json()["user"]["account_type"], "student")
        self.assertEqual(response.json()["user"]["institution"], "Example University")
        self.assertTrue(response.json()["user"]["has_student_id_document"])
        find_user.assert_awaited_once_with("valid-session")

    def test_login_rejects_unverified_accounts(self):
        with (
            patch(
                "backend.main.authenticate_analyst",
                new_callable=AsyncMock,
                side_effect=PermissionError("Confirm your email address before signing in"),
            ),
            patch(
                "backend.main._send_confirmation_email_if_needed",
                new_callable=AsyncMock,
            ) as send_confirmation,
        ):
            response = self.client.post(
                "/auth/login",
                headers={"Origin": "http://localhost:3000"},
                json={
                    "email": "analyst@example.com",
                    "password": "a-strong-password",
                    "account_type": "professional",
                },
            )

        self.assertEqual(response.status_code, 403)
        self.assertEqual(
            response.json()["detail"],
            "Confirm your email address before signing in",
        )
        send_confirmation.assert_awaited_once_with("analyst@example.com")

    def test_mobile_login_resends_confirmation_for_unverified_accounts(self):
        with (
            patch(
                "backend.main.authenticate_analyst",
                new_callable=AsyncMock,
                side_effect=PermissionError("Confirm your email address before signing in"),
            ),
            patch(
                "backend.main._send_confirmation_email_if_needed",
                new_callable=AsyncMock,
            ) as send_confirmation,
        ):
            response = self.client.post(
                "/mobile/auth/login",
                json={
                    "email": "analyst@example.com",
                    "password": "a-strong-password",
                    "account_type": "professional",
                },
            )

        self.assertEqual(response.status_code, 403)
        self.assertEqual(
            response.json()["detail"],
            "Confirm your email address before signing in",
        )
        send_confirmation.assert_awaited_once_with("analyst@example.com")

    def test_resend_confirmation_sends_email_for_unverified_account(self):
        user = SimpleNamespace(
            email="analyst@example.com",
            full_name="Analyst One",
            is_verified=False,
        )
        with (
            patch("backend.main.FRONTEND_ORIGINS", ("http://localhost:3000",)),
            patch(
                "backend.main.find_analyst_by_identifier",
                new_callable=AsyncMock,
                return_value=user,
            ),
            patch(
                "backend.main.issue_verification_token",
                new_callable=AsyncMock,
                return_value="verification-token",
            ),
            patch("backend.main.send_email", new_callable=AsyncMock) as send_email,
        ):
            response = self.client.post(
                "/auth/resend-verification",
                headers={"Origin": "http://localhost:3000"},
                json={"email": "analyst@example.com"},
            )

        self.assertEqual(response.status_code, 202)
        send_email.assert_awaited_once()
        self.assertIn(
            "http://localhost:3000/login?token=verification-token",
            send_email.await_args.args[2],
        )

    def test_confirmation_token_activates_account(self):
        user = SimpleNamespace(email="analyst@example.com")
        with patch(
            "backend.main.verify_analyst_email",
            new_callable=AsyncMock,
            return_value=user,
        ):
            response = self.client.post(
                "/auth/verify",
                json={"token": "v" * 40},
            )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["email"], user.email)

    def test_password_reset_does_not_disclose_account_existence(self):
        user = SimpleNamespace(
            id=7,
            email="analyst@example.com",
            full_name="Analyst One",
            is_verified=True,
        )
        unverified_user = SimpleNamespace(
            id=8,
            email="unverified@example.com",
            full_name="Analyst Two",
            is_verified=False,
        )
        with (
            patch(
                "backend.main.find_analyst_by_identifier",
                new_callable=AsyncMock,
                side_effect=[user, user, None, unverified_user, user],
            ) as find_user,
            patch(
                "backend.main.issue_password_reset_token",
                new_callable=AsyncMock,
                side_effect=["r" * 54, "r" * 54, None],
            ) as issue_token,
            patch("backend.main.FRONTEND_ORIGINS", ("https://dashboard.example",)),
            patch("backend.main.send_email", new_callable=AsyncMock) as send_email,
        ):
            existing_response = self.client.post(
                "/auth/forgot-password",
                json={"identifier": "analyst@example.com"},
            )
            mobile_response = self.client.post(
                "/auth/forgot-password",
                json={"identifier": "+91 (98765) 43210"},
            )
            missing_response = self.client.post(
                "/auth/forgot-password",
                json={"email": "unknown@example.com"},
            )
            unverified_response = self.client.post(
                "/auth/forgot-password",
                json={"identifier": "unverified@example.com"},
            )
            throttled_response = self.client.post(
                "/auth/forgot-password",
                json={"identifier": "analyst@example.com"},
            )

        self.assertEqual(existing_response.status_code, 202)
        self.assertEqual(mobile_response.status_code, 202)
        self.assertEqual(missing_response.status_code, 202)
        self.assertEqual(unverified_response.status_code, 202)
        self.assertEqual(throttled_response.status_code, 202)
        self.assertEqual(existing_response.json(), mobile_response.json())
        self.assertEqual(existing_response.json(), missing_response.json())
        self.assertEqual(existing_response.json(), unverified_response.json())
        self.assertEqual(existing_response.json(), throttled_response.json())
        self.assertIn("does not confirm", existing_response.json()["message"])
        self.assertNotIn("r" * 54, existing_response.text)
        find_user.assert_any_await("analyst@example.com")
        find_user.assert_any_await("+919876543210")
        self.assertEqual(issue_token.await_count, 3)
        self.assertEqual(send_email.await_count, 2)
        self.assertIn(
            "https://dashboard.example/reset-password?token=" + "r" * 54,
            send_email.await_args.args[2],
        )
        self.assertIn(
            "Android app reset code:\n" + "r" * 54,
            send_email.await_args.args[2],
        )

    def test_password_reset_does_not_disclose_ambiguous_identifier(self):
        with (
            patch(
                "backend.main.find_analyst_by_identifier",
                new_callable=AsyncMock,
                side_effect=ValueError(
                    "This mobile number is linked to multiple accounts."
                ),
            ),
            patch("backend.main.logger.warning") as logger_warning,
        ):
            response = self.client.post(
                "/auth/forgot-password",
                json={"identifier": "+919876543210"},
            )

        self.assertEqual(response.status_code, 202)
        self.assertIn("does not confirm", response.json()["message"])
        self.assertNotIn("multiple accounts", response.text)
        logger_warning.assert_called_once_with(
            "Password reset identifier lookup was ambiguous"
        )

    def test_password_reset_does_not_disclose_rate_limit_status(self):
        with (
            patch(
                "backend.main.enforce_auth_rate_limit",
                new_callable=AsyncMock,
                side_effect=HTTPException(
                    status_code=429,
                    detail="Too many requests. Try again later.",
                ),
            ),
            patch(
                "backend.main.find_analyst_by_identifier",
                new_callable=AsyncMock,
            ) as find_user,
        ):
            response = self.client.post(
                "/auth/forgot-password",
                json={"identifier": "analyst@example.com"},
            )

        self.assertEqual(response.status_code, 202)
        self.assertIn("does not confirm", response.json()["message"])
        self.assertNotIn("Retry-After", response.headers)
        find_user.assert_not_awaited()

    def test_password_reset_updates_only_with_a_valid_reset_token(self):
        with patch(
            "backend.main.reset_analyst_password",
            new_callable=AsyncMock,
            side_effect=[True, False],
        ) as reset_password:
            response = self.client.post(
                "/auth/reset-password",
                json={"token": "r" * 40, "password": "a-new-strong-password"},
            )
            reused_response = self.client.post(
                "/auth/reset-password",
                json={"token": "r" * 40, "password": "another-strong-password"},
            )

        self.assertEqual(response.status_code, 200)
        self.assertIn("updated", response.json()["message"])
        self.assertEqual(reused_response.status_code, 400)
        reset_password.assert_any_await("r" * 40, "a-new-strong-password")
        reset_password.assert_any_await("r" * 40, "another-strong-password")

    def test_password_reset_does_not_disclose_mail_provider_failure(self):
        user = SimpleNamespace(
            id=7,
            email="analyst@example.com",
            full_name="Analyst One",
            is_verified=True,
        )
        with (
            patch("backend.main.find_analyst_by_identifier", new_callable=AsyncMock, return_value=user),
            patch(
                "backend.main.issue_password_reset_token",
                new_callable=AsyncMock,
                return_value="r" * 54,
            ),
            patch("backend.main.FRONTEND_ORIGINS", ("https://dashboard.example",)),
            patch(
                "backend.main.send_email",
                new_callable=AsyncMock,
                side_effect=RuntimeError("provider unavailable"),
            ),
            patch("backend.main.logger.exception") as logger_exception,
        ):
            response = self.client.post(
                "/auth/forgot-password",
                json={"identifier": "analyst@example.com"},
            )

        self.assertEqual(response.status_code, 202)
        self.assertIn("does not confirm", response.json()["message"])
        self.assertNotIn("provider unavailable", response.text)
        logger_exception.assert_called_once_with(
            "Password reset email delivery failed"
        )

    def test_password_reset_email_still_supports_android_without_frontend_origin(self):
        user = SimpleNamespace(
            id=7,
            email="analyst@example.com",
            full_name="Analyst One",
            is_verified=True,
        )
        with (
            patch(
                "backend.main.find_analyst_by_identifier",
                new_callable=AsyncMock,
                return_value=user,
            ),
            patch(
                "backend.main.issue_password_reset_token",
                new_callable=AsyncMock,
                return_value="r" * 54,
            ),
            patch("backend.main.FRONTEND_ORIGINS", ()),
            patch("backend.main.send_email", new_callable=AsyncMock) as send_email,
        ):
            response = self.client.post(
                "/auth/forgot-password",
                json={"identifier": "analyst@example.com"},
            )

        self.assertEqual(response.status_code, 202)
        body = send_email.await_args.args[2]
        self.assertIn("Android app reset code:\n" + "r" * 54, body)
        self.assertNotIn("/reset-password?token=", body)

    def test_password_login_does_not_send_notification_before_mfa(self):
        user = SimpleNamespace(
            id=7,
            email="analyst@example.com",
            full_name="Analyst One",
        )
        with (
            patch(
                "backend.main.authenticate_analyst",
                new_callable=AsyncMock,
                return_value=user,
            ),
            patch("backend.main.send_email", new_callable=AsyncMock) as send_email,
            patch(
                "backend.main.save_activity_event",
                new_callable=AsyncMock,
            ),
            patch(
                "backend.main.create_session",
                new_callable=AsyncMock,
            ) as create_session,
        ):
            response = self.client.post(
                "/auth/login",
                headers={"Origin": "http://localhost:3000"},
                json={
                    "email": "analyst@example.com",
                    "password": "a-strong-password",
                    "account_type": "professional",
                },
            )

        self.assertEqual(response.status_code, 200)
        self.assertIn("mfa_required", response.json())
        self.assertNotIn("upi_shield_session", response.cookies)
        create_session.assert_not_awaited()
        send_email.assert_not_awaited()

    def test_page_view_records_only_the_route_path(self):
        with patch(
            "backend.main.save_activity_event",
            new_callable=AsyncMock,
        ) as save_event:
            response = self.client.post(
                "/analytics/visit?tracking=ignored",
                headers={"Origin": "http://localhost:3000"},
                json={"path": "/admin"},
            )

        self.assertEqual(response.status_code, 202)
        save_event.assert_awaited_once_with(
            "page_view",
            metadata={"path": "/admin"},
        )

    def test_admin_endpoints_reject_non_allowlisted_users(self):
        user = SimpleNamespace(email="another.member@gmail.com")
        with (
            patch("backend.main.get_current_user", new_callable=AsyncMock, return_value=user),
            patch(
                "backend.main.get_settings",
                return_value=SimpleNamespace(
                    admin_api_key="test-api-key",
                ),
            ),
        ):
            response = self.client.get(
                "/admin/overview",
                headers={"x-api-key": "test-api-key"},
            )

        self.assertEqual(response.status_code, 403)

    def test_admin_work_items_reject_non_allowlisted_users(self):
        user = SimpleNamespace(email="another.member@gmail.com")
        with patch(
            "backend.main.get_current_user",
            new_callable=AsyncMock,
            return_value=user,
        ):
            response = self.client.get("/admin/work-items")

        self.assertEqual(response.status_code, 403)

    def test_owner_can_read_admin_work_items(self):
        owner = SimpleNamespace(email="upisheild03@gmail.com")
        with patch(
            "backend.main.get_current_user",
            new_callable=AsyncMock,
            return_value=owner,
        ):
            response = self.client.get("/admin/work-items")

        self.assertEqual(response.status_code, 200)
        payload = response.json()
        self.assertEqual(payload["as_of"], "2026-12-16")
        self.assertTrue(payload["items"])
        self.assertTrue(
            all(
                {
                    "id",
                    "title",
                    "area",
                    "kind",
                    "priority",
                    "status",
                    "verification",
                    "summary",
                    "evidence",
                    "acceptance_criteria",
                }
                <= item.keys()
                for item in payload["items"]
            )
        )
        self.assertIn("feature", {item["kind"] for item in payload["items"]})
        self.assertIn("follow_up", {item["kind"] for item in payload["items"]})

    def test_admin_login_rejects_other_accounts_before_mfa(self):
        user = SimpleNamespace(email="another.member@gmail.com")
        with (
            patch(
                "backend.main.enforce_auth_rate_limit",
                new_callable=AsyncMock,
            ),
            patch(
                "backend.main.authenticate_analyst",
                new_callable=AsyncMock,
                return_value=user,
            ),
            patch(
                "backend.main.begin_mfa_challenge",
                new_callable=AsyncMock,
            ) as begin_mfa,
        ):
            response = self.client.post(
                "/auth/admin/login",
                headers={"Origin": "http://localhost:3000"},
                json={
                    "identifier": "another.member@gmail.com",
                    "password": "a-strong-password",
                },
            )

        self.assertEqual(response.status_code, 403)
        begin_mfa.assert_not_awaited()

    def test_owner_can_start_admin_portal_mfa_flow(self):
        owner = SimpleNamespace(email="upisheild03@gmail.com")
        challenge = {
            "mfa_required": True,
            "challenge_token": "challenge-token",
        }
        with (
            patch(
                "backend.main.enforce_auth_rate_limit",
                new_callable=AsyncMock,
            ),
            patch(
                "backend.main.authenticate_analyst",
                new_callable=AsyncMock,
                return_value=owner,
            ),
            patch(
                "backend.main.begin_mfa_challenge",
                new_callable=AsyncMock,
                return_value=challenge,
            ) as begin_mfa,
        ):
            response = self.client.post(
                "/auth/admin/login",
                headers={"Origin": "http://localhost:3000"},
                json={
                    "identifier": "upisheild03@gmail.com",
                    "password": "a-strong-password",
                },
            )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), challenge)
        begin_mfa.assert_awaited_once_with(owner, "web")

    def test_only_the_fixed_owner_email_is_marked_admin(self):
        owner = SimpleNamespace(
            id=1,
            email="UPISHEILD03@GMAIL.COM",
            full_name="UPI Shield Admin",
        )
        other_user = SimpleNamespace(
            id=2,
            email="another.member@gmail.com",
            full_name="Analyst",
        )

        owner_response = analyst_response(owner)
        other_response = analyst_response(other_user)

        self.assertTrue(owner_response["is_admin"])
        self.assertFalse(other_response["is_admin"])

    def test_health_reports_database_outage_as_degraded(self):
        with patch(
            "backend.main.db_health",
            new_callable=AsyncMock,
            return_value=False,
        ):
            response = self.client.get("/health")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["status"], "degraded")
        self.assertFalse(response.json()["services"]["database"])
        self.assertFalse(response.json()["services"]["postgres"])
        self.assertNotIn("neo4j", response.json()["services"])

    def test_liveness_probe_does_not_wait_for_dependencies(self):
        with patch(
            "backend.main.db_health",
            new_callable=AsyncMock,
        ) as database_health:
            response = self.client.get("/health/live")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {"status": "ok"})
        database_health.assert_not_awaited()

    def test_cors_preflight_allows_a_configured_frontend_origin(self):
        self.assertTrue(FRONTEND_ORIGINS)
        origin = FRONTEND_ORIGINS[0]
        response = self.client.options(
            "/captures",
            headers={
                "Origin": origin,
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "authorization,content-type",
            },
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.headers["access-control-allow-origin"],
            origin,
        )
        self.assertEqual(
            response.headers["access-control-allow-credentials"],
            "true",
        )

if __name__ == "__main__":
    unittest.main()

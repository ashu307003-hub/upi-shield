import asyncio
from datetime import datetime, timezone
from io import BytesIO
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from urllib.parse import parse_qs, urlsplit
from unittest.mock import AsyncMock, patch

from fastapi import FastAPI, HTTPException, Request
from fastapi.testclient import TestClient
from PIL import Image
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from backend.community import AlertRequest, _unsubscribe_token, create_community_routers
from backend.db import (
    AnalystUser,
    Base,
    CommunitySubmission,
    NewsletterSubscriber,
    ScamAlert,
    ScamNewsFeedRun,
    ScamNewsItem,
)
from backend.scam_news import NewsItem


class CommunityFeatureTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        database_path = Path(self.temp_dir.name) / "community.sqlite"
        self.engine = create_async_engine(f"sqlite+aiosqlite:///{database_path}")
        self.session_factory = async_sessionmaker(
            self.engine,
            expire_on_commit=False,
        )

        async def create_database():
            async with self.engine.begin() as connection:
                await connection.run_sync(
                    lambda sync_connection: Base.metadata.create_all(
                        sync_connection,
                        tables=[
                            AnalystUser.__table__,
                            CommunitySubmission.__table__,
                            ScamAlert.__table__,
                            ScamNewsItem.__table__,
                            ScamNewsFeedRun.__table__,
                            NewsletterSubscriber.__table__,
                        ],
                    )
                )
            async with self.session_factory() as session:
                session.add(
                    AnalystUser(
                        id=1,
                        email="admin@example.com",
                        password_hash="test-hash",
                    )
                )
                await session.commit()

        asyncio.run(create_database())

        async def require_admin(request: Request):
            if request.headers.get("x-test-admin") != "yes":
                raise HTTPException(status_code=403, detail="Admin required")
            return SimpleNamespace(id=1)

        app = FastAPI()
        public_router, admin_router = create_community_routers(require_admin)
        app.include_router(public_router)
        app.include_router(admin_router)
        self.client = TestClient(app)
        self.session_patch = patch(
            "backend.community.session_factory",
            self.session_factory,
        )
        self.session_patch.start()
        self.rate_patch = patch(
            "backend.community.consume_auth_rate_limit",
            new_callable=AsyncMock,
            return_value=0,
        )
        self.rate_patch.start()
        self.settings_patch = patch(
            "backend.community.get_settings",
            return_value=SimpleNamespace(
                frontend_origins="https://upi-shield.example",
                mfa_encryption_key="x" * 40,
                news_refresh_token="news-refresh-test-secret",
            ),
        )
        self.settings_patch.start()
        self.addCleanup(self.settings_patch.stop)
        self.addCleanup(self.rate_patch.stop)
        self.addCleanup(self.session_patch.stop)

    def tearDown(self):
        self.client.close()
        asyncio.run(self.engine.dispose())
        self.temp_dir.cleanup()

    def test_feedback_requires_consent_and_moderator_approval_for_showcase(self):
        no_consent = self.client.post(
            "/community/feedback",
            json={
                "context": "website",
                "message": "The check results were clear and useful.",
                "name": "Private Name",
                "email": "private@example.com",
                "showcase_consent": False,
            },
        )
        opted_in = self.client.post(
            "/community/feedback",
            json={
                "context": "app",
                "message": "The QR guidance helped me understand the result.",
                "name": "Public Name",
                "email": "private@example.com",
                "showcase_consent": True,
            },
        )

        self.assertEqual(no_consent.status_code, 201)
        self.assertEqual(opted_in.status_code, 201)
        self.assertEqual(self.client.get("/community/showcase").json(), {"items": []})
        self.assertEqual(
            self.client.get("/admin/community/submissions").status_code,
            403,
        )

        queue = self.client.get(
            "/admin/community/submissions",
            headers={"x-test-admin": "yes"},
        ).json()["items"]
        private_id, public_id = [item["id"] for item in queue]
        rejected_publication = self.client.patch(
            f"/admin/community/submissions/{private_id}",
            headers={"x-test-admin": "yes"},
            json={"status": "published", "public_text": "Edited text for display."},
        )
        self.assertEqual(rejected_publication.status_code, 422)

        published = self.client.patch(
            f"/admin/community/submissions/{public_id}",
            headers={"x-test-admin": "yes"},
            json={
                "status": "published",
                "public_text": "Moderator-edited public feedback.",
            },
        )
        self.assertEqual(published.status_code, 200)
        showcase = self.client.get("/community/showcase").json()["items"]
        self.assertEqual(len(showcase), 1)
        self.assertEqual(showcase[0]["text"], "Moderator-edited public feedback.")
        self.assertEqual(showcase[0]["name"], "Public Name")
        self.assertNotIn("email", showcase[0])

    def test_scam_report_evidence_is_private_and_reencoded(self):
        image_bytes_path = Path(self.temp_dir.name) / "evidence.png"
        Image.new("RGB", (4, 4), color=(30, 60, 90)).save(image_bytes_path, "PNG")
        image_bytes = image_bytes_path.read_bytes()

        response = self.client.post(
            "/community/scam-reports",
            data={
                "title": "Suspicious payment screenshot",
                "message": "A seller shared a screenshot that did not match my bank.",
                "privacy_confirmation": "true",
            },
            files={"evidence": ("evidence.png", image_bytes, "image/png")},
        )
        self.assertEqual(response.status_code, 201)
        self.assertEqual(self.client.get("/community/showcase").json(), {"items": []})
        submission_id = self.client.get(
            "/admin/community/submissions",
            headers={"x-test-admin": "yes"},
        ).json()["items"][0]["id"]

        denied = self.client.get(
            f"/admin/community/submissions/{submission_id}/evidence"
        )
        self.assertEqual(denied.status_code, 403)
        evidence = self.client.get(
            f"/admin/community/submissions/{submission_id}/evidence",
            headers={"x-test-admin": "yes"},
        )
        self.assertEqual(evidence.status_code, 200)
        self.assertEqual(evidence.headers["content-type"], "image/jpeg")
        self.assertEqual(evidence.headers["cache-control"], "private, no-store")
        with Image.open(BytesIO(evidence.content)) as sanitized:
            self.assertEqual(sanitized.format, "JPEG")

        invalid = self.client.post(
            "/community/scam-reports",
            data={
                "title": "Invalid evidence image",
                "message": "A report with an invalid image should be rejected.",
                "privacy_confirmation": "true",
            },
            files={"evidence": ("evidence.png", b"not an image", "image/png")},
        )
        self.assertEqual(invalid.status_code, 400)

    def test_newsletter_requires_confirmation_and_supports_unsubscribe(self):
        with patch("backend.community.send_email", new_callable=AsyncMock) as send_email:
            response = self.client.post(
                "/community/newsletter/subscribe",
                json={"email": "reader@example.com"},
            )

        self.assertEqual(response.status_code, 202)
        confirmation_url = send_email.await_args.args[2].splitlines()[2]
        token = parse_qs(urlsplit(confirmation_url).query)["token"][0]

        async def read_subscriber():
            async with self.session_factory() as session:
                return await session.get(NewsletterSubscriber, 1)

        subscriber = asyncio.run(read_subscriber())
        self.assertIsNone(subscriber.confirmed_at)
        confirmation = self.client.post(
            "/community/newsletter/confirm",
            json={"token": token},
        )
        self.assertEqual(confirmation.status_code, 200)

        async def create_unsubscribe_token():
            async with self.session_factory() as session:
                current = await session.get(NewsletterSubscriber, 1)
                return _unsubscribe_token(current)

        unsubscribe_token = asyncio.run(create_unsubscribe_token())
        unsubscribed = self.client.post(
            "/community/newsletter/unsubscribe",
            json={"token": unsubscribe_token},
        )
        self.assertEqual(unsubscribed.status_code, 200)
        self.assertEqual(
            self.client.post(
                "/community/newsletter/unsubscribe",
                json={"token": unsubscribe_token},
            ).status_code,
            400,
        )

        async def read_active_state():
            async with self.session_factory() as session:
                current = await session.get(NewsletterSubscriber, 1)
                return current.is_active

        self.assertFalse(asyncio.run(read_active_state()))

    def test_advisories_require_https_and_send_only_after_admin_publication(self):
        with self.assertRaises(ValueError):
            AlertRequest(
                title="A clear advisory title",
                summary="A sufficiently detailed source-linked advisory summary.",
                source_name="Official source",
                source_url="http://example.com/advisory",
            )
        with self.assertRaises(ValueError):
            AlertRequest(
                title="        ",
                summary="A sufficiently detailed source-linked advisory summary.",
                source_name="Official source",
                source_url="https://example.com/advisory",
            )
        with self.assertRaises(ValueError):
            AlertRequest(
                title="A clear advisory title",
                summary="A sufficiently detailed source-linked advisory summary.",
                source_name="Official source",
                source_url="https://user:password@example.com/advisory",
            )

        with patch("backend.community._send_alert_updates", new_callable=AsyncMock):
            response = self.client.post(
                "/admin/community/alerts",
                headers={"x-test-admin": "yes"},
                json={
                    "title": "A verified advisory",
                    "summary": "A detailed description of the source-linked risk.",
                    "source_name": "Official source",
                    "source_url": "https://example.com/advisory",
                },
            )
        self.assertEqual(response.status_code, 201)
        alerts = self.client.get("/community/alerts").json()["items"]
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["source_url"], "https://example.com/advisory")

    def test_scheduled_scam_news_refresh_is_protected_and_idempotent(self):
        async def create_subscriber():
            async with self.session_factory() as session:
                session.add(
                    NewsletterSubscriber(
                        email="reader@example.com",
                        unsubscribe_nonce="unsubscribe-test-nonce",
                        confirmed_at=datetime.now(timezone.utc),
                        is_active=True,
                    )
                )
                await session.commit()

        asyncio.run(create_subscriber())
        news_item = NewsItem(
            source_key="rbi",
            source_name="Reserve Bank of India",
            title="RBI warns about a new UPI payment fraud",
            source_url="https://rbi.org.in/example?ref=123",
            published_at=None,
        )
        with (
            patch(
                "backend.community.fetch_news_items",
                new_callable=AsyncMock,
                return_value=([news_item], []),
            ) as fetch_news,
            patch(
                "backend.community.send_email",
                new_callable=AsyncMock,
            ) as send_email,
        ):
            denied = self.client.post("/community/news/refresh")
            self.assertEqual(denied.status_code, 403)
            fetch_news.assert_not_awaited()

            headers = {"X-News-Refresh-Token": "news-refresh-test-secret"}
            first = self.client.post(
                "/community/news/refresh",
                headers=headers,
            )
            replay = self.client.post(
                "/community/news/refresh",
                headers=headers,
            )

        self.assertEqual(first.status_code, 200)
        self.assertEqual(first.json()["new_items"], 1)
        self.assertEqual(replay.status_code, 200)
        self.assertEqual(replay.json()["new_items"], 0)
        send_email.assert_awaited_once()
        self.assertIn("not independently verified", send_email.await_args.args[2])
        self.assertIn(
            "https://rbi.org.in/example?ref=123",
            send_email.await_args.args[2],
        )

        feed = self.client.get("/community/news")
        self.assertEqual(feed.status_code, 200)
        self.assertEqual(feed.json()["items"][0]["verification_status"], "unverified")
        self.assertIsNone(feed.json()["items"][0]["image_url"])
        self.assertIsNotNone(feed.json()["last_checked_at"])
        self.assertEqual(feed.json()["failed_sources"], [])


if __name__ == "__main__":
    unittest.main()

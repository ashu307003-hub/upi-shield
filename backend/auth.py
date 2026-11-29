import asyncio
import base64
import hashlib
import hmac
import logging
import secrets
import time
from email.message import EmailMessage
from datetime import datetime, timedelta, timezone
from email.utils import formataddr
from smtplib import SMTP, SMTP_SSL

import httpx
from sqlalchemy import delete, select, update

from .config import get_settings
from .db import (
    ActivityEvent,
    AnalystSession,
    AnalystUser,
    EmailVerificationToken,
    PasswordResetToken,
    session_factory,
)


logger = logging.getLogger(__name__)

SESSION_COOKIE_NAME = "upi_shield_session"
SESSION_TTL = timedelta(days=7)
VERIFICATION_TTL = timedelta(hours=24)
PASSWORD_RESET_TTL = timedelta(minutes=30)
PASSWORD_SCRYPT_N = 2**14
_last_activity_cleanup = 0.0
_activity_cleanup_lock = asyncio.Lock()


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    password_hash = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=PASSWORD_SCRYPT_N,
        r=8,
        p=1,
        dklen=64,
    )
    return f"scrypt${PASSWORD_SCRYPT_N}$8$1${salt.hex()}${password_hash.hex()}"


def verify_password(password: str, encoded_hash: str) -> bool:
    try:
        algorithm, n, r, p, salt_hex, expected_hex = encoded_hash.split("$")
        if algorithm != "scrypt":
            return False
        actual = hashlib.scrypt(
            password.encode("utf-8"),
            salt=bytes.fromhex(salt_hex),
            n=int(n),
            r=int(r),
            p=int(p),
            dklen=len(bytes.fromhex(expected_hex)),
        )
        return hmac.compare_digest(actual.hex(), expected_hex)
    except (ValueError, TypeError):
        return False


def _hash_session_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _send_email(to_email: str, subject: str, body: str) -> None:
    settings = get_settings()
    if settings.email_provider == "gmail_api":
        required_settings = {
            "GMAIL_CLIENT_ID": settings.gmail_client_id,
            "GMAIL_CLIENT_SECRET": settings.gmail_client_secret,
            "GMAIL_REFRESH_TOKEN": settings.gmail_refresh_token,
            "REPORT_FROM_EMAIL": settings.report_from_email,
        }
        missing_settings = [
            name for name, value in required_settings.items() if not value.strip()
        ]
        if missing_settings:
            raise RuntimeError(
                f"{', '.join(missing_settings)} must be configured"
            )

        try:
            token_response = httpx.post(
                "https://oauth2.googleapis.com/token",
                data={
                    "client_id": settings.gmail_client_id,
                    "client_secret": settings.gmail_client_secret,
                    "refresh_token": settings.gmail_refresh_token,
                    "grant_type": "refresh_token",
                },
                timeout=15,
            )
            token_response.raise_for_status()
        except httpx.HTTPError as error:
            status_code = (
                error.response.status_code
                if isinstance(error, httpx.HTTPStatusError)
                else None
            )
            detail = (
                f"Google OAuth token request returned HTTP {status_code}"
                if status_code is not None
                else "Google OAuth token request failed"
            )
            raise RuntimeError(detail) from error

        try:
            token_payload = token_response.json()
        except ValueError as error:
            raise RuntimeError(
                "Google OAuth token response was not valid JSON"
            ) from error
        access_token = (
            token_payload.get("access_token")
            if isinstance(token_payload, dict)
            else None
        )
        if not isinstance(access_token, str) or not access_token:
            raise RuntimeError(
                "Google OAuth token response did not include an access token"
            )

        message = EmailMessage()
        message["From"] = formataddr(("UPI Shield", settings.report_from_email))
        message["To"] = to_email
        message["Subject"] = subject
        message.set_content(body)
        raw_message = base64.urlsafe_b64encode(message.as_bytes()).decode("ascii")
        raw_message = raw_message.rstrip("=")

        try:
            response = httpx.post(
                "https://gmail.googleapis.com/gmail/v1/users/me/messages/send",
                headers={"Authorization": f"Bearer {access_token}"},
                json={"raw": raw_message},
                timeout=15,
            )
            response.raise_for_status()
            logger.info(
                "Gmail API accepted email request (HTTP %s)",
                response.status_code,
            )
        except httpx.HTTPError as error:
            status_code = (
                error.response.status_code
                if isinstance(error, httpx.HTTPStatusError)
                else None
            )
            detail = (
                f"Gmail API email request returned HTTP {status_code}"
                if status_code is not None
                else "Gmail API email request failed"
            )
            raise RuntimeError(detail) from error
        return

    if not settings.smtp_host or not settings.report_from_email:
        raise RuntimeError("SMTP_HOST and REPORT_FROM_EMAIL must be configured")

    message = EmailMessage()
    message["From"] = formataddr(("UPI Shield", settings.report_from_email))
    message["To"] = to_email
    message["Subject"] = subject
    message.set_content(body)

    client_type = SMTP_SSL if settings.smtp_use_ssl else SMTP
    with client_type(settings.smtp_host, settings.smtp_port, timeout=15) as client:
        if settings.smtp_starttls and not settings.smtp_use_ssl:
            client.starttls()
        if settings.smtp_username:
            client.login(settings.smtp_username, settings.smtp_password)
        client.send_message(message)
        logger.info("SMTP server accepted email request")


async def send_email(to_email: str, subject: str, body: str) -> None:
    await asyncio.to_thread(_send_email, to_email, subject, body)


async def create_analyst(
    full_name: str,
    email: str,
    mobile_number: str,
    password: str,
    *,
    account_type: str,
    academic_session: str | None = None,
    institution: str | None = None,
    department: str | None = None,
    course: str | None = None,
    study_year: str | None = None,
    student_id_document: str | None = None,
    employer: str | None = None,
    job_title: str | None = None,
    employment_type: str | None = None,
    employee_id: str | None = None,
) -> AnalystUser:
    async with session_factory() as session:
        user = AnalystUser(
            email=email,
            full_name=full_name,
            mobile_number=mobile_number,
            account_type=account_type,
            academic_session=academic_session or "",
            institution=institution or "",
            department=department or "",
            course=course or "",
            study_year=study_year or "",
            student_id_document=student_id_document,
            employer=employer or "",
            job_title=job_title or "",
            employment_type=employment_type or "",
            employee_id=employee_id or "",
            password_hash=await asyncio.to_thread(hash_password, password),
            is_verified=False,
        )
        session.add(user)
        await session.commit()
        await session.refresh(user)
        await save_activity_event(
            "registration",
            user_id=user.id,
            metadata={"email": user.email},
            session=session,
        )
        return user


async def issue_verification_token(
    user: AnalystUser,
    minimum_interval_seconds: int = 0,
) -> str | None:
    token = secrets.token_urlsafe(40)
    now = datetime.now(timezone.utc)
    async with session_factory() as session:
        result = await session.execute(
            select(EmailVerificationToken).where(
                EmailVerificationToken.user_id == user.id
            )
        )
        existing = result.scalar_one_or_none()
        issued_at = existing.issued_at if existing is not None else None
        if issued_at is not None and issued_at.tzinfo is None:
            issued_at = issued_at.replace(tzinfo=timezone.utc)
        if (
            issued_at is not None
            and minimum_interval_seconds
            and (now - issued_at).total_seconds()
            < minimum_interval_seconds
        ):
            return None
        await session.execute(
            delete(EmailVerificationToken).where(
                EmailVerificationToken.user_id == user.id
            )
        )
        session.add(
            EmailVerificationToken(
                token_hash=_hash_session_token(token),
                user_id=user.id,
                expires_at=now + VERIFICATION_TTL,
            )
        )
        await session.commit()
    return token


async def verify_analyst_email(token: str) -> AnalystUser | None:
    now = datetime.now(timezone.utc)
    async with session_factory() as session:
        result = await session.execute(
            select(EmailVerificationToken).where(
                EmailVerificationToken.token_hash == _hash_session_token(token),
                EmailVerificationToken.expires_at > now,
            )
        )
        verification = result.scalar_one_or_none()
        if verification is None:
            return None

        user = await session.get(AnalystUser, verification.user_id)
        if user is None:
            await session.delete(verification)
            await session.commit()
            return None

        user.is_verified = True
        user.verified_at = now
        await session.delete(verification)
        session.add(
            ActivityEvent(
                user_id=user.id,
                event_type="email_verified",
                event_metadata={},
            )
        )
        await session.commit()
        return user


async def find_analyst_by_email(email: str) -> AnalystUser | None:
    async with session_factory() as session:
        result = await session.execute(
            select(AnalystUser).where(AnalystUser.email == email)
        )
        return result.scalar_one_or_none()


async def issue_password_reset_token(
    user: AnalystUser,
    minimum_interval_seconds: int = 0,
) -> str | None:
    token = secrets.token_urlsafe(40)
    now = datetime.now(timezone.utc)
    async with session_factory() as session:
        await session.execute(
            select(AnalystUser.id)
            .where(AnalystUser.id == user.id)
            .with_for_update()
        )
        result = await session.execute(
            select(PasswordResetToken).where(
                PasswordResetToken.user_id == user.id
            )
        )
        existing = result.scalar_one_or_none()
        issued_at = existing.issued_at if existing is not None else None
        if issued_at is not None and issued_at.tzinfo is None:
            issued_at = issued_at.replace(tzinfo=timezone.utc)
        if (
            issued_at is not None
            and minimum_interval_seconds
            and (now - issued_at).total_seconds() < minimum_interval_seconds
        ):
            return None

        await session.execute(
            delete(PasswordResetToken).where(
                PasswordResetToken.user_id == user.id
            )
        )
        session.add(
            PasswordResetToken(
                token_hash=_hash_session_token(token),
                user_id=user.id,
                expires_at=now + PASSWORD_RESET_TTL,
            )
        )
        await session.commit()
    return token


async def reset_analyst_password(token: str, password: str) -> bool:
    now = datetime.now(timezone.utc)
    async with session_factory() as session:
        result = await session.execute(
            select(PasswordResetToken)
            .where(
                PasswordResetToken.token_hash == _hash_session_token(token),
                PasswordResetToken.expires_at > now,
            )
            .with_for_update()
        )
        reset_token = result.scalar_one_or_none()
        if reset_token is None:
            return False

        user = await session.get(AnalystUser, reset_token.user_id)
        if user is None:
            await session.delete(reset_token)
            await session.commit()
            return False

        user.password_hash = await asyncio.to_thread(hash_password, password)
        await session.execute(
            delete(PasswordResetToken).where(
                PasswordResetToken.user_id == user.id
            )
        )
        await session.execute(
            delete(AnalystSession).where(AnalystSession.user_id == user.id)
        )
        session.add(
            ActivityEvent(
                user_id=user.id,
                event_type="password_reset",
                event_metadata={},
            )
        )
        await session.commit()
    return True


async def authenticate_analyst(email: str, password: str) -> AnalystUser | None:
    async with session_factory() as session:
        result = await session.execute(
            select(AnalystUser).where(AnalystUser.email == email)
        )
        user = result.scalar_one_or_none()
        if user is None or not await asyncio.to_thread(
            verify_password,
            password,
            user.password_hash,
        ):
            return None
        if not user.is_verified:
            raise PermissionError("Confirm your email address before signing in")
        return user


async def record_login(user: AnalystUser) -> None:
    now = datetime.now(timezone.utc)
    async with session_factory() as session:
        await session.execute(
            update(AnalystUser)
            .where(AnalystUser.id == user.id)
            .values(
                login_count=AnalystUser.login_count + 1,
                last_login_at=now,
            )
        )
        session.add(
            ActivityEvent(
                user_id=user.id,
                event_type="login",
                event_metadata={},
            )
        )
        await session.commit()


async def save_activity_event(
    event_type: str,
    user_id: int | None = None,
    metadata: dict | None = None,
    session=None,
) -> None:
    global _last_activity_cleanup
    now_monotonic = time.monotonic()
    if now_monotonic - _last_activity_cleanup >= 86400:
        async with _activity_cleanup_lock:
            now_monotonic = time.monotonic()
            if now_monotonic - _last_activity_cleanup >= 86400:
                from sqlalchemy import delete

                from .config import get_settings

                cutoff = datetime.now(timezone.utc) - timedelta(
                    days=get_settings().activity_retention_days
                )
                async with session_factory() as cleanup_session:
                    await cleanup_session.execute(
                        delete(ActivityEvent).where(
                            ActivityEvent.created_at < cutoff
                        )
                    )
                    await cleanup_session.commit()
                _last_activity_cleanup = time.monotonic()

    event = ActivityEvent(
        user_id=user_id,
        event_type=event_type,
        event_metadata=metadata or {},
    )
    if session is not None:
        session.add(event)
        await session.commit()
        return
    async with session_factory() as activity_session:
        activity_session.add(event)
        await activity_session.commit()


async def create_session(user_id: int) -> str:
    token = secrets.token_urlsafe(32)
    now = datetime.now(timezone.utc)
    async with session_factory() as session:
        await session.execute(
            delete(AnalystSession).where(AnalystSession.expires_at <= now)
        )
        session.add(
            AnalystSession(
                token_hash=_hash_session_token(token),
                user_id=user_id,
                expires_at=now + SESSION_TTL,
            )
        )
        await session.commit()
    return token


async def find_analyst_by_session(token: str | None) -> AnalystUser | None:
    if not token:
        return None
    now = datetime.now(timezone.utc)
    async with session_factory() as session:
        result = await session.execute(
            select(AnalystUser)
            .join(AnalystSession, AnalystSession.user_id == AnalystUser.id)
            .where(
                AnalystSession.token_hash == _hash_session_token(token),
                AnalystSession.expires_at > now,
            )
        )
        return result.scalar_one_or_none()


async def revoke_session(token: str | None) -> None:
    if not token:
        return
    async with session_factory() as session:
        await session.execute(
            delete(AnalystSession).where(
                AnalystSession.token_hash == _hash_session_token(token)
            )
        )
        await session.commit()

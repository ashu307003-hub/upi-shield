import hashlib
import hmac
import logging
import secrets
from datetime import datetime, timedelta, timezone
from smtplib import SMTPException
from io import BytesIO
from typing import Callable, Literal
from urllib.parse import urlsplit

from fastapi import (
    APIRouter,
    BackgroundTasks,
    Depends,
    File,
    Form,
    Header,
    HTTPException,
    Request,
    UploadFile,
)
from fastapi.responses import Response
from PIL import Image, ImageOps, UnidentifiedImageError
from pydantic import (
    BaseModel,
    Field,
    HttpUrl,
    TypeAdapter,
    ValidationInfo,
    ValidationError,
    field_validator,
)
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from .auth import consume_auth_rate_limit, send_email
from .config import get_settings
from .db import (
    CommunitySubmission,
    NewsletterSubscriber,
    ScamAlert,
    ScamNewsFeedRun,
    ScamNewsItem,
    session_factory,
)
from .models import AuthCredentials
from .scam_news import NewsItem, fetch_news_items


logger = logging.getLogger(__name__)
MAX_EVIDENCE_BYTES = 4 * 1024 * 1024
MAX_EVIDENCE_PIXELS = 16_000_000
CONFIRMATION_TTL = timedelta(hours=24)
CONFIRMATION_COOLDOWN = timedelta(minutes=2)
HTTP_URL_ADAPTER = TypeAdapter(HttpUrl)


async def _send_scam_news_digest(items: list[ScamNewsItem]) -> int:
    if not items:
        return 0

    async with session_factory() as session:
        subscribers = (
            await session.execute(
                select(NewsletterSubscriber).where(
                    NewsletterSubscriber.is_active.is_(True),
                    NewsletterSubscriber.confirmed_at.is_not(None),
                )
            )
        ).scalars().all()
        recipients = [
            (
                subscriber.id,
                subscriber.email,
                _unsubscribe_token(subscriber),
            )
            for subscriber in subscribers
        ]

    failures = 0
    for subscriber_id, email, unsubscribe_token in recipients:
        item_lines = [
            f"- {item.title}\n  Source: {item.source_name}\n  {item.source_url}"
            for item in items
        ]
        body = (
            "UPI Shield twice-daily UPI safety news digest\n\n"
            "These are source-linked news reports. UPI Shield has not "
            "independently verified each report, and a news report is not "
            "proof that a specific payment request is fraudulent.\n\n"
            + "\n\n".join(item_lines)
            + f"\n\nView updates: {_web_origin()}/alerts"
            + f"\nUnsubscribe: {_web_origin()}/newsletter/unsubscribe"
            f"?token={unsubscribe_token}"
            + "\n\nNever share your UPI PIN or OTP."
        )
        try:
            await send_email(
                email,
                "UPI Shield: twice-daily UPI safety digest",
                body,
            )
        except (RuntimeError, OSError, SMTPException):
            failures += 1
            logger.error(
                "Could not deliver a scam-news digest to subscriber id %s.",
                subscriber_id,
            )
    return failures


async def _refresh_scam_news() -> dict[str, int | list[str]]:
    fetched_items, failed_sources = await fetch_news_items()
    if not fetched_items:
        async with session_factory() as session:
            session.add(
                ScamNewsFeedRun(
                    failed_sources=failed_sources,
                    items_found=0,
                    new_items=0,
                )
            )
            await session.commit()
        return {
            "new_items": 0,
            "email_failures": 0,
            "failed_sources": failed_sources,
        }

    source_urls = list({item.source_url for item in fetched_items})
    async with session_factory() as session:
        known_urls = set(
            (
                await session.execute(
                    select(ScamNewsItem.source_url).where(
                        ScamNewsItem.source_url.in_(source_urls)
                    )
                )
            ).scalars().all()
        )
        new_items = [
            item for item in fetched_items if item.source_url not in known_urls
        ]
        session.add_all(
            [
                ScamNewsItem(
                    source_key=item.source_key,
                    source_name=item.source_name,
                    title=item.title,
                    source_url=item.source_url,
                    published_at=item.published_at,
                    image_url=None,
                )
                for item in new_items
            ]
        )
        session.add(
            ScamNewsFeedRun(
                failed_sources=failed_sources,
                items_found=len(fetched_items),
                new_items=len(new_items),
            )
        )
        await session.commit()

    if not new_items:
        return {
            "new_items": 0,
            "email_failures": 0,
            "failed_sources": failed_sources,
        }

    async with session_factory() as session:
        saved_items = (
            await session.execute(
                select(ScamNewsItem)
                .where(ScamNewsItem.source_url.in_(
                    [item.source_url for item in new_items]
                ))
                .order_by(ScamNewsItem.published_at.desc())
            )
        ).scalars().all()
    email_failures = await _send_scam_news_digest(saved_items)
    return {
        "new_items": len(saved_items),
        "email_failures": email_failures,
        "failed_sources": failed_sources,
    }


class FeedbackRequest(BaseModel):
    context: Literal["website", "app"]
    message: str = Field(min_length=10, max_length=2000)
    name: str | None = Field(default=None, max_length=80)
    email: str | None = Field(default=None, max_length=254)
    showcase_consent: bool = False

    @field_validator("message")
    @classmethod
    def normalize_message(cls, value: str) -> str:
        value = value.strip()
        if len(value) < 10:
            raise ValueError("Please enter at least 10 characters.")
        if any(ord(character) < 32 and character not in "\n\t" for character in value):
            raise ValueError("Feedback must not contain control characters.")
        return value

    @field_validator("name")
    @classmethod
    def normalize_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = " ".join(value.split())
        if any(ord(character) < 32 for character in value):
            raise ValueError("Name must not contain control characters.")
        return value or None

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str | None) -> str | None:
        if value is None or not value.strip():
            return None
        return AuthCredentials.normalize_email(value)


class NewsletterRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        return AuthCredentials.normalize_email(value)


class TokenRequest(BaseModel):
    token: str = Field(min_length=32, max_length=256)


class ReviewRequest(BaseModel):
    status: Literal["reviewed", "published", "rejected"]
    public_text: str | None = Field(default=None, max_length=1200)

    @field_validator("public_text")
    @classmethod
    def normalize_public_text(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        return value or None


class AlertRequest(BaseModel):
    title: str = Field(min_length=8, max_length=160)
    summary: str = Field(min_length=20, max_length=2000)
    source_name: str = Field(min_length=2, max_length=120)
    source_url: HttpUrl

    @field_validator("title", "summary", "source_name")
    @classmethod
    def normalize_text(cls, value: str, info: ValidationInfo) -> str:
        value = value.strip()
        minimums = {"title": 8, "summary": 20, "source_name": 2}
        field_name = info.field_name or ""
        if len(value) < minimums.get(field_name, 1):
            field_label = (field_name or "text").replace("_", " ").capitalize()
            raise ValueError(
                f"{field_label} is too short."
            )
        if any(ord(character) < 32 and character not in "\n\t" for character in value):
            raise ValueError("Text must not contain control characters.")
        return value

    @field_validator("source_url")
    @classmethod
    def require_https_source(cls, value: HttpUrl) -> HttpUrl:
        if value.scheme != "https":
            raise ValueError("Advisory sources must use HTTPS.")
        if value.username or value.password:
            raise ValueError("Advisory sources must not contain URL credentials.")
        if len(str(value)) > 2048:
            raise ValueError("The advisory source URL is too long.")
        return value


def _client_identity(request: Request) -> str:
    return request.client.host if request.client else "unknown"


async def _enforce_limit(
    scope: str,
    identity: str,
    *,
    limit: int,
    window_seconds: int = 3600,
) -> None:
    retry_after = await consume_auth_rate_limit(
        scope,
        identity,
        limit=limit,
        window_seconds=window_seconds,
    )
    if retry_after:
        raise HTTPException(
            status_code=429,
            detail="Too many requests. Please try again later.",
            headers={"Retry-After": str(retry_after)},
        )


def _optional_url(value: str, label: str) -> str | None:
    value = value.strip()
    if not value:
        return None
    if len(value) > 2048:
        raise HTTPException(status_code=422, detail=f"The {label} is too long.")
    try:
        parsed = HTTP_URL_ADAPTER.validate_python(value)
    except ValidationError:
        raise HTTPException(status_code=422, detail=f"Enter a valid {label}.") from None
    parts = urlsplit(str(parsed))
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise HTTPException(status_code=422, detail=f"Enter a valid {label}.")
    if parts.username or parts.password:
        raise HTTPException(
            status_code=422,
            detail=f"The {label} must not contain a username or password.",
        )
    return str(parsed)


async def _sanitize_evidence(upload: UploadFile) -> bytes:
    allowed_formats = {
        "image/jpeg": "JPEG",
        "image/png": "PNG",
        "image/webp": "WEBP",
    }
    expected_format = allowed_formats.get(upload.content_type or "")
    if expected_format is None:
        await upload.close()
        raise HTTPException(
            status_code=415,
            detail="Evidence must be a JPEG, PNG, or WebP image.",
        )

    try:
        content = await upload.read(MAX_EVIDENCE_BYTES + 1)
    finally:
        await upload.close()
    if not content:
        raise HTTPException(status_code=400, detail="The evidence image is empty.")
    if len(content) > MAX_EVIDENCE_BYTES:
        raise HTTPException(status_code=413, detail="Evidence images must be 4 MB or smaller.")

    try:
        with Image.open(BytesIO(content)) as image:
            if image.format != expected_format:
                raise HTTPException(
                    status_code=415,
                    detail="The image contents do not match the selected file type.",
                )
            if image.width * image.height > MAX_EVIDENCE_PIXELS:
                raise HTTPException(
                    status_code=413,
                    detail="The image dimensions are too large.",
                )
            image.verify()
        with Image.open(BytesIO(content)) as image:
            normalized = ImageOps.exif_transpose(image).convert("RGB")
            output = BytesIO()
            normalized.save(output, format="JPEG", quality=85, optimize=True)
    except (
        UnidentifiedImageError,
        OSError,
        ValueError,
        Image.DecompressionBombError,
    ) as error:
        raise HTTPException(
            status_code=400,
            detail="The evidence file is not a valid image.",
        ) from error

    sanitized = output.getvalue()
    if len(sanitized) > MAX_EVIDENCE_BYTES:
        raise HTTPException(
            status_code=413,
            detail="The processed evidence image is too large.",
        )
    return sanitized


def _web_origin() -> str:
    origins = [
        origin.strip().rstrip("/")
        for origin in get_settings().frontend_origins.split(",")
        if origin.strip()
    ]
    if not origins:
        raise RuntimeError("FRONTEND_ORIGINS must contain the public website origin.")
    return origins[0]


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _unsubscribe_token(subscriber: NewsletterSubscriber) -> str:
    secret = get_settings().mfa_encryption_key
    if len(secret) < 32:
        raise RuntimeError("MFA_ENCRYPTION_KEY must be at least 32 characters.")
    payload = f"{subscriber.id}:{subscriber.unsubscribe_nonce}"
    signature = hmac.new(
        secret.encode("utf-8"),
        payload.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return f"{payload}:{signature}"


async def _send_alert_updates(alert_id: int) -> None:
    async with session_factory() as session:
        alert = await session.get(ScamAlert, alert_id)
        if alert is None:
            logger.error("Newsletter alert %s disappeared before delivery.", alert_id)
            return
        message_data = (
            alert.title,
            alert.summary,
            alert.source_name,
            alert.source_url,
            _web_origin(),
        )

    title, summary, source_name, source_url, web_origin = message_data
    failed = 0
    last_subscriber_id = 0
    while True:
        async with session_factory() as session:
            subscribers = (
                await session.execute(
                    select(NewsletterSubscriber)
                    .where(
                        NewsletterSubscriber.id > last_subscriber_id,
                        NewsletterSubscriber.is_active.is_(True),
                        NewsletterSubscriber.confirmed_at.is_not(None),
                    )
                    .order_by(NewsletterSubscriber.id)
                    .limit(500)
                )
            ).scalars().all()
            recipients = [
                (
                    subscriber.id,
                    subscriber.email,
                    _unsubscribe_token(subscriber),
                )
                for subscriber in subscribers
            ]
        if not recipients:
            break
        for subscriber_id, email, token in recipients:
            body = (
                "A UPI Shield moderator published a verified-source scam advisory.\n\n"
                f"{title}\n\n{summary}\n\n"
                f"Source: {source_name}\n{source_url}\n\n"
                f"Read the alert: {web_origin}/alerts#alert-{alert_id}\n"
                f"Unsubscribe: {web_origin}/newsletter/unsubscribe?token={token}\n\n"
                "This advisory is informational and is not a guarantee that a payment "
                "or website is safe."
            )
            try:
                await send_email(email, f"UPI Shield advisory: {title}", body)
            except (RuntimeError, SMTPException, OSError):
                failed += 1
                logger.exception(
                    "Could not deliver a published alert to subscriber id %s.",
                    subscriber_id,
                )
            last_subscriber_id = subscriber_id
    if failed:
        logger.error(
            "Alert %s newsletter delivery finished with %s failure(s).",
            alert_id,
            failed,
        )


def create_community_routers(
    require_admin: Callable,
) -> tuple[APIRouter, APIRouter]:
    public = APIRouter(prefix="/community", tags=["community"])
    admin = APIRouter(
        prefix="/admin/community",
        tags=["admin community"],
        dependencies=[Depends(require_admin)],
    )

    @public.post("/feedback", status_code=201)
    async def submit_feedback(
        payload: FeedbackRequest,
        request: Request,
    ) -> dict[str, str]:
        await _enforce_limit(
            "community-feedback",
            _client_identity(request),
            limit=5,
        )
        submission = CommunitySubmission(
            kind="feedback",
            context=payload.context,
            message=payload.message,
            name=payload.name,
            email=payload.email,
            showcase_consent=payload.showcase_consent,
        )
        async with session_factory() as session:
            session.add(submission)
            await session.commit()
        return {
            "message": (
                "Thank you. Your feedback is queued for review; it will only "
                "appear publicly if you opted in and a moderator approves it."
            )
        }

    @public.post("/scam-reports", status_code=201)
    async def submit_scam_report(
        request: Request,
        title: str = Form(..., min_length=8, max_length=160),
        message: str = Form(..., min_length=20, max_length=2000),
        website_url: str = Form(""),
        name: str = Form("", max_length=80),
        email: str = Form("", max_length=254),
        privacy_confirmation: bool = Form(False),
        evidence: UploadFile | None = File(None),
    ) -> dict[str, str]:
        await _enforce_limit(
            "community-scam-report",
            _client_identity(request),
            limit=3,
        )
        if not privacy_confirmation:
            raise HTTPException(
                status_code=422,
                detail="Confirm that the image is redacted and may be privately reviewed.",
            )
        title = title.strip()
        message = message.strip()
        if len(title) < 8 or len(message) < 20:
            raise HTTPException(
                status_code=422,
                detail="Add a clear title and at least 20 characters of details.",
            )
        if any(
            ord(character) < 32 and character not in "\n\t"
            for character in title + message
        ):
            raise HTTPException(
                status_code=422,
                detail="Report text must not contain control characters.",
            )
        if len(website_url) > 2048:
            raise HTTPException(
                status_code=422,
                detail="The website URL is too long.",
            )
        safe_name = " ".join(name.split()) or None
        if any(ord(character) < 32 for character in safe_name or ""):
            raise HTTPException(status_code=422, detail="Name contains invalid characters.")
        try:
            safe_email = (
                AuthCredentials.normalize_email(email)
                if email.strip()
                else None
            )
        except ValueError as error:
            raise HTTPException(
                status_code=422,
                detail="Enter a valid contact email address.",
            ) from error
        safe_url = _optional_url(website_url, "website URL")
        image_bytes = await _sanitize_evidence(evidence) if evidence else None

        submission = CommunitySubmission(
            kind="scam_report",
            title=title,
            message=message,
            name=safe_name,
            email=safe_email,
            website_url=safe_url,
            evidence_image=image_bytes,
            evidence_content_type="image/jpeg" if image_bytes else None,
        )
        async with session_factory() as session:
            session.add(submission)
            await session.commit()
        return {
            "message": (
                "Your report is private and queued for review. We verify reports "
                "against attributable sources before publishing an alert."
            )
        }

    @public.get("/showcase")
    async def feedback_showcase() -> dict[str, list[dict]]:
        async with session_factory() as session:
            submissions = (
                await session.execute(
                    select(CommunitySubmission)
                    .where(
                        CommunitySubmission.kind == "feedback",
                        CommunitySubmission.status == "published",
                        CommunitySubmission.showcase_consent.is_(True),
                    )
                    .order_by(CommunitySubmission.reviewed_at.desc())
                    .limit(20)
                )
            ).scalars().all()
        return {
            "items": [
                {
                    "id": item.id,
                    "context": item.context,
                    "name": item.name or "UPI Shield user",
                    "text": item.public_text,
                }
                for item in submissions
                if item.public_text
            ]
        }

    @public.get("/alerts")
    async def published_alerts() -> dict[str, list[dict]]:
        async with session_factory() as session:
            alerts = (
                await session.execute(
                    select(ScamAlert)
                    .order_by(ScamAlert.published_at.desc())
                    .limit(50)
                )
            ).scalars().all()
        return {
            "items": [
                {
                    "id": alert.id,
                    "title": alert.title,
                    "summary": alert.summary,
                    "source_name": alert.source_name,
                    "source_url": alert.source_url,
                    "published_at": (
                        alert.published_at.isoformat()
                        if alert.published_at
                        else None
                    ),
                }
                for alert in alerts
            ]
        }

    @public.get("/news")
    async def published_news() -> dict[str, object]:
        async with session_factory() as session:
            items = (
                await session.execute(
                    select(ScamNewsItem)
                    .order_by(
                        ScamNewsItem.published_at.desc().nullslast(),
                        ScamNewsItem.imported_at.desc(),
                    )
                    .limit(50)
                )
            ).scalars().all()
            last_run = (
                await session.execute(
                    select(ScamNewsFeedRun)
                    .order_by(ScamNewsFeedRun.checked_at.desc())
                    .limit(1)
                )
            ).scalar_one_or_none()
        return {
            "items": [
                {
                    "id": item.id,
                    "title": item.title,
                    "source_name": item.source_name,
                    "source_url": item.source_url,
                    "image_url": item.image_url,
                    "published_at": (
                        item.published_at.isoformat()
                        if item.published_at
                        else None
                    ),
                    "imported_at": (
                        item.imported_at.isoformat()
                        if item.imported_at
                        else None
                    ),
                    "verification_status": "unverified",
                }
                for item in items
            ],
            "last_checked_at": (
                last_run.checked_at.isoformat() if last_run else None
            ),
            "failed_sources": last_run.failed_sources if last_run else [],
        }

    @public.post("/news/refresh", include_in_schema=False)
    async def refresh_news(
        refresh_token: str | None = Header(
            default=None,
            alias="X-News-Refresh-Token",
        ),
    ) -> dict[str, int | list[str]]:
        expected_token = get_settings().news_refresh_token
        if not expected_token:
            raise HTTPException(
                status_code=503,
                detail="Scheduled news updates are not configured.",
            )
        if not refresh_token or not hmac.compare_digest(
            refresh_token,
            expected_token,
        ):
            raise HTTPException(status_code=403, detail="Invalid refresh token.")
        try:
            return await _refresh_scam_news()
        except RuntimeError as error:
            logger.error(
                "Scheduled scam-news refresh failed (error_type=%s).",
                type(error).__name__,
            )
            raise HTTPException(
                status_code=503,
                detail="Scam-news sources are temporarily unavailable.",
            ) from error

    @public.post("/newsletter/subscribe", status_code=202)
    async def subscribe(
        payload: NewsletterRequest,
        request: Request,
    ) -> dict[str, str]:
        await _enforce_limit(
            "community-newsletter-ip",
            _client_identity(request),
            limit=5,
        )
        await _enforce_limit(
            "community-newsletter-email",
            payload.email,
            limit=3,
        )
        now = datetime.now(timezone.utc)
        token = secrets.token_urlsafe(32)
        token_hash = _token_hash(token)
        try:
            async with session_factory() as session:
                subscriber = (
                    await session.execute(
                        select(NewsletterSubscriber).where(
                            NewsletterSubscriber.email == payload.email
                        )
                    )
                ).scalar_one_or_none()
                if subscriber and subscriber.confirmed_at and subscriber.is_active:
                    return {
                        "message": (
                            "If this address can be subscribed, a confirmation email "
                            "will arrive shortly."
                        )
                    }
                if (
                    subscriber
                    and subscriber.confirmation_sent_at
                    and now - subscriber.confirmation_sent_at < CONFIRMATION_COOLDOWN
                ):
                    return {
                        "message": (
                            "If this address can be subscribed, a confirmation email "
                            "will arrive shortly."
                        )
                    }
                if subscriber is None:
                    subscriber = NewsletterSubscriber(
                        email=payload.email,
                        unsubscribe_nonce=secrets.token_urlsafe(32),
                    )
                    session.add(subscriber)
                else:
                    subscriber.unsubscribe_nonce = secrets.token_urlsafe(32)
                    subscriber.is_active = True
                subscriber.confirmation_token_hash = token_hash
                subscriber.confirmation_expires_at = now + CONFIRMATION_TTL
                subscriber.confirmation_sent_at = now
                subscriber.confirmed_at = None
                await session.commit()
                subscriber_id = subscriber.id
        except IntegrityError:
            async with session_factory() as session:
                existing = (
                    await session.execute(
                        select(NewsletterSubscriber.id).where(
                            NewsletterSubscriber.email == payload.email
                        )
                    )
                ).scalar_one_or_none()
            if existing is None:
                raise
            return {
                "message": (
                    "If this address can be subscribed, a confirmation email "
                    "will arrive shortly."
                )
            }

        confirmation_url = (
            f"{_web_origin()}/newsletter/confirm?token={token}"
        )
        try:
            await send_email(
                payload.email,
                "Confirm UPI Shield scam advisory updates",
                (
                    "Confirm your request to receive UPI Shield advisories:\n\n"
                    f"{confirmation_url}\n\n"
                    "Only moderator-verified advisories are emailed. "
                    "You can unsubscribe from any update."
                ),
            )
        except (RuntimeError, SMTPException, OSError) as error:
            logger.exception(
                "Newsletter confirmation email failed for subscriber id %s.",
                subscriber_id,
            )
            async with session_factory() as session:
                current = await session.get(NewsletterSubscriber, subscriber_id)
                if current and current.confirmation_token_hash == token_hash:
                    current.confirmation_sent_at = None
                    await session.commit()
            raise HTTPException(
                status_code=503,
                detail="Email confirmation is unavailable. Please try again later.",
            ) from error
        return {
            "message": (
                "If this address can be subscribed, a confirmation email "
                "will arrive shortly."
            )
        }

    @public.post("/newsletter/confirm")
    async def confirm_subscription(
        payload: TokenRequest,
        request: Request,
    ) -> dict[str, str]:
        await _enforce_limit(
            "community-newsletter-confirm",
            _client_identity(request),
            limit=10,
        )
        now = datetime.now(timezone.utc)
        async with session_factory() as session:
            subscriber = (
                await session.execute(
                    select(NewsletterSubscriber).where(
                        NewsletterSubscriber.confirmation_token_hash
                        == _token_hash(payload.token)
                    )
                )
            ).scalar_one_or_none()
            if subscriber is None or subscriber.confirmation_expires_at is None:
                raise HTTPException(status_code=400, detail="This confirmation link is invalid.")
            expires_at = subscriber.confirmation_expires_at
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=timezone.utc)
            if expires_at <= now:
                raise HTTPException(
                    status_code=410,
                    detail="This confirmation link has expired. Subscribe again for a new link.",
                )
            subscriber.confirmed_at = now
            subscriber.confirmation_token_hash = None
            subscriber.confirmation_expires_at = None
            await session.commit()
        return {"message": "Your email is confirmed. You’ll receive verified UPI Shield advisories."}

    @public.post("/newsletter/unsubscribe")
    async def unsubscribe(
        payload: TokenRequest,
        request: Request,
    ) -> dict[str, str]:
        await _enforce_limit(
            "community-newsletter-unsubscribe",
            _client_identity(request),
            limit=10,
        )
        parts = payload.token.split(":")
        if len(parts) != 3 or not parts[0].isdigit():
            raise HTTPException(status_code=400, detail="This unsubscribe link is invalid.")
        subscriber_id, nonce, signature = int(parts[0]), parts[1], parts[2]
        secret = get_settings().mfa_encryption_key
        if len(secret) < 32:
            raise HTTPException(status_code=503, detail="Unsubscribe service is unavailable.")
        payload_to_sign = f"{subscriber_id}:{nonce}"
        expected = hmac.new(
            secret.encode("utf-8"),
            payload_to_sign.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(signature, expected):
            raise HTTPException(status_code=400, detail="This unsubscribe link is invalid.")

        async with session_factory() as session:
            subscriber = await session.get(NewsletterSubscriber, subscriber_id)
            if subscriber is None or not hmac.compare_digest(
                subscriber.unsubscribe_nonce,
                nonce,
            ):
                raise HTTPException(status_code=400, detail="This unsubscribe link is invalid.")
            subscriber.is_active = False
            subscriber.unsubscribe_nonce = secrets.token_urlsafe(32)
            subscriber.confirmation_token_hash = None
            subscriber.confirmation_expires_at = None
            await session.commit()
        return {"message": "You have been unsubscribed from UPI Shield email updates."}

    @admin.get("/submissions")
    async def admin_submissions(
        status: Literal["pending", "reviewed", "published", "rejected"] = "pending",
        limit: int = 100,
    ) -> dict[str, list[dict]]:
        if not 1 <= limit <= 200:
            raise HTTPException(status_code=422, detail="limit must be 1-200.")
        async with session_factory() as session:
            submissions = (
                await session.execute(
                    select(CommunitySubmission)
                    .where(CommunitySubmission.status == status)
                    .order_by(CommunitySubmission.created_at.asc())
                    .limit(limit)
                )
            ).scalars().all()
        return {
            "items": [
                {
                    "id": item.id,
                    "kind": item.kind,
                    "context": item.context,
                    "title": item.title,
                    "message": item.message,
                    "name": item.name,
                    "email": item.email,
                    "website_url": item.website_url,
                    "showcase_consent": item.showcase_consent,
                    "has_evidence": item.evidence_image is not None,
                    "status": item.status,
                    "created_at": (
                        item.created_at.isoformat() if item.created_at else None
                    ),
                }
                for item in submissions
            ]
        }

    @admin.get("/submissions/{submission_id}/evidence")
    async def admin_evidence(submission_id: int) -> Response:
        async with session_factory() as session:
            submission = await session.get(CommunitySubmission, submission_id)
            if submission is None or submission.evidence_image is None:
                raise HTTPException(status_code=404, detail="Evidence image not found.")
            image = submission.evidence_image
        return Response(
            content=image,
            media_type="image/jpeg",
            headers={"Cache-Control": "private, no-store"},
        )

    @admin.patch("/submissions/{submission_id}")
    async def review_submission(
        submission_id: int,
        payload: ReviewRequest,
    ) -> dict[str, str]:
        async with session_factory() as session:
            submission = await session.get(CommunitySubmission, submission_id)
            if submission is None:
                raise HTTPException(status_code=404, detail="Submission not found.")
            if payload.status == "published":
                if submission.kind != "feedback":
                    raise HTTPException(
                        status_code=422,
                        detail=(
                            "Scam reports stay private. Publish a separate alert "
                            "only after verifying an attributable source."
                        ),
                    )
                if not submission.showcase_consent or not payload.public_text:
                    raise HTTPException(
                        status_code=422,
                        detail=(
                            "Public feedback requires explicit consent and "
                            "moderator-edited display text."
                        ),
                    )
                submission.public_text = payload.public_text
            else:
                submission.public_text = None
            submission.status = payload.status
            submission.reviewed_at = datetime.now(timezone.utc)
            await session.commit()
        return {"message": f"Submission marked {payload.status}."}

    @admin.post("/alerts", status_code=201)
    async def create_alert(
        payload: AlertRequest,
        background_tasks: BackgroundTasks,
        admin_user=Depends(require_admin),
    ) -> dict:
        alert = ScamAlert(
            title=payload.title,
            summary=payload.summary,
            source_name=payload.source_name,
            source_url=str(payload.source_url),
            published_by_id=admin_user.id,
        )
        async with session_factory() as session:
            session.add(alert)
            await session.commit()
            await session.refresh(alert)
            alert_id = alert.id
        background_tasks.add_task(_send_alert_updates, alert_id)
        return {
            "message": (
                "Verified-source alert published. Email updates have been queued "
                "for confirmed subscribers."
            ),
            "alert_id": alert_id,
        }

    return public, admin

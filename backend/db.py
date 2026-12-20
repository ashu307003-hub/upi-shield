from collections.abc import AsyncIterator
from datetime import datetime
import json

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    JSON,
    LargeBinary,
    String,
    Text,
    func,
    select,
)
from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from .config import get_settings

engine = create_async_engine(
    get_settings().database_url,
    pool_pre_ping=True,
)


session_factory = async_sessionmaker(
    engine,
    expire_on_commit=False,
)


class Base(DeclarativeBase):
    pass


# ============================================================
# Analyst authentication
# ============================================================

class AnalystUser(Base):
    __tablename__ = "analyst_users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    email: Mapped[str] = mapped_column(String(254), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(256))
    full_name: Mapped[str] = mapped_column(String(120), default="")
    mobile_number: Mapped[str] = mapped_column(String(16), default="")
    account_type: Mapped[str] = mapped_column(
        String(24),
        nullable=False,
        default="professional",
    )
    academic_session: Mapped[str] = mapped_column(String(40), default="")
    institution: Mapped[str] = mapped_column(String(160), default="")
    department: Mapped[str] = mapped_column(String(120), default="")
    course: Mapped[str] = mapped_column(String(160), default="")
    study_year: Mapped[str] = mapped_column(String(40), default="")
    student_id_document: Mapped[str | None] = mapped_column(
        String(80),
        nullable=True,
    )
    employer: Mapped[str] = mapped_column(String(160), default="")
    job_title: Mapped[str] = mapped_column(String(120), default="")
    employment_type: Mapped[str] = mapped_column(String(60), default="")
    employee_id: Mapped[str] = mapped_column(String(80), default="")
    is_verified: Mapped[bool] = mapped_column(default=False, index=True)
    mfa_secret_encrypted: Mapped[str | None] = mapped_column(Text, nullable=True)
    verified_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    login_count: Mapped[int] = mapped_column(Integer, default=0)
    last_login_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
    )


class EmailVerificationToken(Base):
    __tablename__ = "email_verification_tokens"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("analyst_users.id", ondelete="CASCADE"),
        index=True,
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        index=True,
    )
    issued_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
    )


class PasswordResetToken(Base):
    __tablename__ = "password_reset_tokens"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("analyst_users.id", ondelete="CASCADE"),
        unique=True,
        index=True,
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        index=True,
    )
    issued_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
    )


class AnalystSession(Base):
    __tablename__ = "analyst_sessions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("analyst_users.id", ondelete="CASCADE"),
        index=True,
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        index=True,
    )


class MFAChallenge(Base):
    __tablename__ = "mfa_challenges"

    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("analyst_users.id", ondelete="CASCADE"),
        index=True,
    )
    purpose: Mapped[str] = mapped_column(String(16))
    client_type: Mapped[str] = mapped_column(String(8))
    encrypted_secret: Mapped[str | None] = mapped_column(Text, nullable=True)
    code_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        index=True,
    )
    used_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )


class MFARecoveryCode(Base):
    __tablename__ = "mfa_recovery_codes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("analyst_users.id", ondelete="CASCADE"),
        index=True,
    )
    code_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    used_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )


class AuthRateLimitBucket(Base):
    __tablename__ = "auth_rate_limit_buckets"

    key_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    window_started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        index=True,
    )
    hit_count: Mapped[int] = mapped_column(Integer)


class ActivityEvent(Base):
    __tablename__ = "activity_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int | None] = mapped_column(
        ForeignKey("analyst_users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    event_type: Mapped[str] = mapped_column(String(64), index=True)
    event_metadata: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        index=True,
    )


class CommunitySubmission(Base):
    __tablename__ = "community_submissions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    kind: Mapped[str] = mapped_column(String(24), index=True)
    context: Mapped[str | None] = mapped_column(String(24), nullable=True)
    title: Mapped[str | None] = mapped_column(String(160), nullable=True)
    message: Mapped[str] = mapped_column(Text)
    name: Mapped[str | None] = mapped_column(String(80), nullable=True)
    email: Mapped[str | None] = mapped_column(String(254), nullable=True)
    website_url: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    showcase_consent: Mapped[bool] = mapped_column(Boolean, default=False)
    evidence_image: Mapped[bytes | None] = mapped_column(
        LargeBinary,
        nullable=True,
    )
    evidence_content_type: Mapped[str | None] = mapped_column(
        String(80),
        nullable=True,
    )
    status: Mapped[str] = mapped_column(String(16), default="pending", index=True)
    public_text: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        index=True,
    )
    reviewed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )


class ScamAlert(Base):
    __tablename__ = "scam_alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    title: Mapped[str] = mapped_column(String(160))
    summary: Mapped[str] = mapped_column(Text)
    source_name: Mapped[str] = mapped_column(String(120))
    source_url: Mapped[str] = mapped_column(String(2048))
    published_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        index=True,
    )
    published_by_id: Mapped[int] = mapped_column(
        ForeignKey("analyst_users.id", ondelete="RESTRICT"),
        index=True,
    )


class ScamNewsItem(Base):
    __tablename__ = "scam_news_items"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_key: Mapped[str] = mapped_column(String(40), index=True)
    source_name: Mapped[str] = mapped_column(String(120))
    title: Mapped[str] = mapped_column(String(240))
    source_url: Mapped[str] = mapped_column(String(2048), unique=True)
    image_url: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    published_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        index=True,
    )
    imported_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        index=True,
    )


class ScamNewsFeedRun(Base):
    __tablename__ = "scam_news_feed_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    checked_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        index=True,
    )
    failed_sources: Mapped[list[str]] = mapped_column(JSON, default=list)
    items_found: Mapped[int] = mapped_column(Integer, default=0)
    new_items: Mapped[int] = mapped_column(Integer, default=0)


class NewsletterSubscriber(Base):
    __tablename__ = "newsletter_subscribers"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    email: Mapped[str] = mapped_column(String(254), unique=True, index=True)
    confirmation_token_hash: Mapped[str | None] = mapped_column(
        String(64),
        unique=True,
        nullable=True,
    )
    confirmation_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    confirmation_sent_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    unsubscribe_nonce: Mapped[str] = mapped_column(String(64), unique=True)
    confirmed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
    )


# ============================================================
# Detection table
# ============================================================

class DetectionRecord(Base):
    __tablename__ = "detections"

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
    )

    owner_id: Mapped[int | None] = mapped_column(
        ForeignKey("analyst_users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )

    url: Mapped[str] = mapped_column(
        String(2048),
        index=True,
    )

    brand: Mapped[str | None] = mapped_column(
        String(100),
        nullable=True,
    )

    score: Mapped[float] = mapped_column(
        Float,
        default=0.0,
    )

    verdict: Mapped[str] = mapped_column(
        String(32),
        index=True,
    )

    screenshot: Mapped[str] = mapped_column(
        String(2048),
    )

    screenshot_drive_id: Mapped[str | None] = mapped_column(
        String(256),
        nullable=True,
    )

    dom: Mapped[str] = mapped_column(
        String(2048),
    )

    signals: Mapped[dict] = mapped_column(
        JSON,
        default=dict,
    )

    evidence: Mapped[dict] = mapped_column(
        JSON,
        default=dict,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        index=True,
    )


# ============================================================
# Threat Intelligence table
# ============================================================

class ThreatIntelRecord(Base):
    __tablename__ = "threat_intelligence"

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
        autoincrement=True,
    )

    indicator_id: Mapped[str] = mapped_column(
        String(64),
        unique=True,
        index=True,
        nullable=False,
    )

    indicator_type: Mapped[str] = mapped_column(
        String(32),
        index=True,
        nullable=False,
    )

    indicator: Mapped[str] = mapped_column(
        Text,
        index=True,
        nullable=False,
    )

    source: Mapped[str] = mapped_column(
        String(128),
        nullable=False,
    )

    confidence: Mapped[float] = mapped_column(
        Float,
        nullable=False,
        default=0.5,
    )

    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )

    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )

    tags: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        default="[]",
    )


# ============================================================
# JSON safety
# ============================================================

def make_json_safe(value):
    """
    Convert values produced by NumPy/OpenCV/ML libraries
    into values that PostgreSQL JSON can serialize.
    """

    if value is None:
        return None

    if isinstance(value, (str, int, float, bool)):
        return value

    if isinstance(value, dict):
        return {
            str(key): make_json_safe(item)
            for key, item in value.items()
        }

    if isinstance(value, (list, tuple, set)):
        return [
            make_json_safe(item)
            for item in value
        ]

    # NumPy scalar values
    if hasattr(value, "item"):
        try:
            return make_json_safe(value.item())
        except (ValueError, TypeError):
            pass

    # NumPy arrays
    if hasattr(value, "tolist"):
        try:
            return make_json_safe(value.tolist())
        except (ValueError, TypeError):
            pass

    return str(value)


# ============================================================
# Database initialization
# ============================================================

async def init_db() -> None:
    async with engine.begin() as connection:
        await connection.run_sync(
            Base.metadata.create_all
        )
        await connection.run_sync(_migrate_mfa_challenge_columns)
        await connection.run_sync(_migrate_analyst_user_columns)
        await connection.run_sync(_migrate_detection_owner_column)
        await connection.run_sync(_migrate_detection_storage_columns)


def _migrate_mfa_challenge_columns(connection) -> None:
    from sqlalchemy import inspect

    columns = {
        column["name"]
        for column in inspect(connection).get_columns("mfa_challenges")
    }
    if "code_hash" not in columns:
        connection.exec_driver_sql(
            'ALTER TABLE mfa_challenges ADD COLUMN "code_hash" VARCHAR(64)'
        )


def _migrate_analyst_user_columns(connection) -> None:
    from sqlalchemy import inspect

    columns = {
        column["name"]
        for column in inspect(connection).get_columns("analyst_users")
    }
    additions = {
        "full_name": "VARCHAR(120) NOT NULL DEFAULT ''",
        "mobile_number": "VARCHAR(16) NOT NULL DEFAULT ''",
        "account_type": "VARCHAR(24) NOT NULL DEFAULT 'professional'",
        "academic_session": "VARCHAR(40) NOT NULL DEFAULT ''",
        "institution": "VARCHAR(160) NOT NULL DEFAULT ''",
        "department": "VARCHAR(120) NOT NULL DEFAULT ''",
        "course": "VARCHAR(160) NOT NULL DEFAULT ''",
        "study_year": "VARCHAR(40) NOT NULL DEFAULT ''",
        "student_id_document": "VARCHAR(80)",
        "employer": "VARCHAR(160) NOT NULL DEFAULT ''",
        "job_title": "VARCHAR(120) NOT NULL DEFAULT ''",
        "employment_type": "VARCHAR(60) NOT NULL DEFAULT ''",
        "employee_id": "VARCHAR(80) NOT NULL DEFAULT ''",
        "is_verified": "BOOLEAN NOT NULL DEFAULT FALSE",
        "verified_at": "TIMESTAMP WITH TIME ZONE",
        "login_count": "INTEGER NOT NULL DEFAULT 0",
        "last_login_at": "TIMESTAMP WITH TIME ZONE",
        "mfa_secret_encrypted": "TEXT",
    }
    added_verification_status = "is_verified" not in columns
    added_mfa_secret = "mfa_secret_encrypted" not in columns
    for name, definition in additions.items():
        if name not in columns:
            connection.exec_driver_sql(
                f'ALTER TABLE analyst_users ADD COLUMN "{name}" {definition}'
            )
    if added_verification_status:
        connection.exec_driver_sql(
            "UPDATE analyst_users SET is_verified = TRUE"
        )
    if added_mfa_secret:
        if inspect(connection).has_table("analyst_sessions"):
            connection.exec_driver_sql("DELETE FROM analyst_sessions")

    verification_columns = {
        column["name"]
        for column in inspect(connection).get_columns("email_verification_tokens")
    }
    if "issued_at" not in verification_columns:
        connection.exec_driver_sql(
            "ALTER TABLE email_verification_tokens ADD COLUMN "
            '"issued_at" TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP'
        )


def _migrate_detection_owner_column(connection) -> None:
    from sqlalchemy import inspect

    columns = {
        column["name"]
        for column in inspect(connection).get_columns("detections")
    }
    if "owner_id" not in columns:
        connection.exec_driver_sql(
            'ALTER TABLE detections ADD COLUMN "owner_id" INTEGER '
            'REFERENCES analyst_users(id) ON DELETE SET NULL'
        )
        connection.exec_driver_sql(
            "CREATE INDEX IF NOT EXISTS ix_detections_owner_id "
            "ON detections (owner_id)"
        )


def _migrate_detection_storage_columns(connection) -> None:
    from sqlalchemy import inspect

    columns = {
        column["name"]
        for column in inspect(connection).get_columns("detections")
    }
    if "screenshot_drive_id" not in columns:
        connection.exec_driver_sql(
            'ALTER TABLE detections ADD COLUMN "screenshot_drive_id" VARCHAR(256)'
        )


# ============================================================
# Detection persistence
# ============================================================

async def save_detection(
    session: AsyncSession,
    result: dict,
    screenshot: str,
    dom: str,
    owner_id: int | None = None,
    screenshot_drive_id: str | None = None,
    commit: bool = True,
) -> DetectionRecord:

    signals = make_json_safe(
        result.get("behavioral", {})
    )

    evidence = make_json_safe(
        {
            "visual": result.get("visual", {}),
            "domain_intel": result.get(
                "domain_intel",
                {},
            ),
            "components": result.get(
                "components",
                {},
            ),
            "provider_references": result.get(
                "provider_references",
                [],
            ),
            "reasons": result.get(
                "reasons",
                [],
            ),
            "phash_distance": result.get(
                "phash_distance"
            ),
        }
    )

    record = DetectionRecord(
        owner_id=owner_id,
        url=result["url"],
        brand=result.get("brand"),
        score=float(result["score"]),
        verdict=result["verdict"],
        screenshot=screenshot,
        screenshot_drive_id=screenshot_drive_id,
        dom=dom,
        signals=signals,
        evidence=evidence,
    )

    session.add(record)
    await session.flush()

    if commit:
        await session.commit()
        await session.refresh(record)

    return record


async def get_detections(
    session: AsyncSession,
    verdict: str | None = None,
    owner_id: int | None = None,
) -> list[DetectionRecord]:

    query = (
        select(DetectionRecord)
        .order_by(
            DetectionRecord.created_at.desc()
        )
    )

    if verdict:
        query = query.where(
            DetectionRecord.verdict == verdict
        )

    if owner_id is not None:
        query = query.where(DetectionRecord.owner_id == owner_id)

    result = await session.execute(query)

    return list(result.scalars())


async def get_detection_by_id(
    session: AsyncSession,
    detection_id: int,
    owner_id: int | None = None,
) -> DetectionRecord | None:

    query = select(DetectionRecord).where(DetectionRecord.id == detection_id)
    if owner_id is not None:
        query = query.where(DetectionRecord.owner_id == owner_id)
    result = await session.execute(query)

    return result.scalar_one_or_none()


# ============================================================
# Threat Intelligence persistence
# ============================================================

def _parse_datetime(value: str) -> datetime:
    """
    Convert ISO-8601 timestamp into a timezone-aware datetime.
    """

    parsed = datetime.fromisoformat(
        value.replace("Z", "+00:00")
    )

    if parsed.tzinfo is None:
        parsed = parsed.astimezone()

    return parsed


async def save_threat_intel(
    records: list[dict],
) -> int:
    """
    Insert or update normalized threat-intelligence records.

    Existing indicators are updated instead of duplicated.
    """

    saved = 0

    async with session_factory() as session:

        for record in records:

            result = await session.execute(
                select(ThreatIntelRecord).where(
                    ThreatIntelRecord.indicator_id
                    == record["id"]
                )
            )

            existing = result.scalar_one_or_none()

            if existing:

                existing.last_seen = _parse_datetime(
                    record["last_seen"]
                )

                existing.confidence = float(
                    record["confidence"]
                )

                existing.source = record["source"]

                existing.tags = json.dumps(
                    record.get("tags", [])
                )

            else:

                item = ThreatIntelRecord(
                    indicator_id=record["id"],
                    indicator_type=record["type"],
                    indicator=record["indicator"],
                    source=record["source"],
                    confidence=float(
                        record["confidence"]
                    ),
                    first_seen=_parse_datetime(
                        record["first_seen"]
                    ),
                    last_seen=_parse_datetime(
                        record["last_seen"]
                    ),
                    tags=json.dumps(
                        record.get("tags", [])
                    ),
                )

                session.add(item)

                saved += 1

        await session.commit()

    return saved


async def get_threat_intel(
    indicator_type: str | None = None,
) -> list[ThreatIntelRecord]:

    async with session_factory() as session:

        query = (
            select(ThreatIntelRecord)
            .order_by(
                ThreatIntelRecord.last_seen.desc()
            )
        )

        if indicator_type:
            query = query.where(
                ThreatIntelRecord.indicator_type
                == indicator_type
            )

        result = await session.execute(query)

        return list(result.scalars())


async def find_threat_indicator(indicator: str) -> ThreatIntelRecord | None:
    from urllib.parse import urlparse

    raw = indicator.strip().lower()

    candidates = [raw]

    # If input is a URL, also check hostname.
    if "://" in raw:
        parsed = urlparse(raw)
        hostname = (parsed.hostname or "").lower()

        if hostname:
            candidates.append(hostname)

    async with session_factory() as session:
        # 1. Exact URL/domain/IP match
        result = await session.execute(
            select(ThreatIntelRecord)
            .where(ThreatIntelRecord.indicator.in_(candidates))
            .order_by(ThreatIntelRecord.confidence.desc())
        )

        match = result.scalars().first()

        if match:
            return match

        # 2. Domain intelligence:
        # If observed URL is a subdomain, match a known parent domain.
        if "://" in raw:
            parsed = urlparse(raw)
            hostname = (parsed.hostname or "").lower()

            if hostname:
                result = await session.execute(
                    select(ThreatIntelRecord)
                    .where(
                        ThreatIntelRecord.indicator_type == "domain"
                    )
                    .order_by(ThreatIntelRecord.confidence.desc())
                )

                records = result.scalars().all()

                for record in records:
                    known_domain = record.indicator.lower()

                    if (
                        hostname == known_domain
                        or hostname.endswith("." + known_domain)
                    ):
                        return record

    return None

    async with session_factory() as session:

        result = await session.execute(
            select(ThreatIntelRecord).where(
                ThreatIntelRecord.indicator
                == indicator
            )
        )

        return result.scalar_one_or_none()


# ============================================================
# Database session
# ============================================================

async def get_db_session() -> AsyncIterator[AsyncSession]:

    async with session_factory() as session:
        yield session


# ============================================================
# Health checks
# ============================================================

async def db_health() -> bool:

    try:

        async with engine.connect() as connection:

            await connection.exec_driver_sql(
                "SELECT 1"
            )

        return True

    except Exception:

        return False


# ============================================================
# Shutdown
# ============================================================

async def close_connections() -> None:

    await engine.dispose()
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from html import unescape
from html.parser import HTMLParser
import asyncio
import logging
import re
from urllib.parse import urlsplit
import xml.etree.ElementTree as ET

import httpx


logger = logging.getLogger(__name__)
MAX_FEED_BYTES = 3 * 1024 * 1024
MAX_ITEMS_PER_SOURCE = 12


@dataclass(frozen=True)
class NewsSource:
    key: str
    name: str
    feed_url: str
    allowed_hosts: tuple[str, ...]


@dataclass(frozen=True)
class NewsItem:
    source_key: str
    source_name: str
    title: str
    source_url: str
    published_at: datetime | None


SOURCES = (
    NewsSource(
        key="rbi",
        name="Reserve Bank of India",
        feed_url="https://rbi.org.in/pressreleases_rss.xml",
        allowed_hosts=("rbi.org.in",),
    ),
)

PAYMENT_CONTEXT = re.compile(
    r"\bupi\b|unified payments interface|digital payments?|payment apps?|"
    r"qr code|bank transfer|online transaction",
    re.IGNORECASE,
)
FRAUD_LANGUAGE = re.compile(
    r"\bscams?\b|\bfraud(?:ulent)?\b|\bphishing\b|\bcybercrime\b|"
    r"\bcyber crime\b|\bcheated\b|\bduped\b|"
    r"\bunauthori[sz]ed transaction",
    re.IGNORECASE,
)


class _TextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []

    def handle_data(self, data: str) -> None:
        if data.strip():
            self.parts.append(data.strip())


def _plain_text(value: str) -> str:
    parser = _TextExtractor()
    parser.feed(unescape(value))
    return " ".join(" ".join(parser.parts).split())


def _child_text(element: ET.Element, *names: str) -> str:
    accepted = {name.lower() for name in names}
    for child in element:
        if child.tag.rsplit("}", 1)[-1].lower() in accepted:
            return "".join(child.itertext()).strip()
    return ""


def _parse_date(value: str) -> datetime | None:
    if not value:
        return None
    try:
        parsed = parsedate_to_datetime(value)
    except (TypeError, ValueError, OverflowError):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _allowed_article_url(source: NewsSource, value: str) -> str | None:
    try:
        parts = urlsplit(value.strip())
        hostname = (parts.hostname or "").lower()
        port = parts.port
    except ValueError:
        return None
    if (
        parts.scheme.lower() != "https"
        or not hostname
        or parts.username is not None
        or parts.password is not None
        or port not in (None, 443)
        or not any(
            hostname == allowed or hostname.endswith(f".{allowed}")
            for allowed in source.allowed_hosts
        )
    ):
        return None
    return value.strip().split("#", 1)[0]


def parse_news_feed(source: NewsSource, content: bytes) -> list[NewsItem]:
    if not content or len(content) > MAX_FEED_BYTES:
        raise ValueError("News feed is empty or exceeds the size limit.")
    upper_content = content.upper()
    if b"<!DOCTYPE" in upper_content or b"<!ENTITY" in upper_content:
        raise ValueError("News feed must not contain a document type declaration.")
    try:
        root = ET.fromstring(content)
    except ET.ParseError as error:
        raise ValueError("News source returned invalid feed XML.") from error

    entries = [
        element
        for element in root.iter()
        if element.tag.rsplit("}", 1)[-1].lower() in {"item", "entry"}
    ]
    results: list[NewsItem] = []
    seen_urls: set[str] = set()
    for entry in entries:
        title = _plain_text(_child_text(entry, "title"))[:240]
        description = _plain_text(
            _child_text(entry, "description", "summary", "content")
        )[:8000]
        context = f"{title} {description}"
        if (
            not title
            or not PAYMENT_CONTEXT.search(context)
            or not FRAUD_LANGUAGE.search(context)
        ):
            continue

        link = _child_text(entry, "link")
        if not link:
            for child in entry:
                if child.tag.rsplit("}", 1)[-1].lower() == "link":
                    link = child.attrib.get("href", "")
                    if child.attrib.get("rel", "alternate") == "alternate":
                        break
        article_url = _allowed_article_url(source, link)
        if article_url is None or article_url in seen_urls:
            continue
        seen_urls.add(article_url)
        results.append(
            NewsItem(
                source_key=source.key,
                source_name=source.name,
                title=title,
                source_url=article_url,
                published_at=_parse_date(
                    _child_text(entry, "pubDate", "published", "updated")
                ),
            )
        )
        if len(results) >= MAX_ITEMS_PER_SOURCE:
            break
    return results


async def _fetch_source(
    client: httpx.AsyncClient,
    source: NewsSource,
) -> list[NewsItem]:
    async with client.stream("GET", source.feed_url) as response:
        if _allowed_article_url(source, str(response.url)) is None:
            raise ValueError("News feed redirected outside its source domain.")
        response.raise_for_status()
        content = bytearray()
        async for chunk in response.aiter_bytes():
            if len(chunk) > MAX_FEED_BYTES - len(content):
                raise ValueError("News feed exceeds the size limit.")
            content.extend(chunk)
    return parse_news_feed(source, bytes(content))


async def fetch_news_items() -> tuple[list[NewsItem], list[str]]:
    headers = {
        "Accept": "application/rss+xml, application/atom+xml, application/xml, text/xml",
        "User-Agent": "UPI-Shield-News-Reader/1.0 (+https://upi-shield-web.onrender.com/alerts)",
    }
    timeout = httpx.Timeout(15.0, connect=5.0)
    async with httpx.AsyncClient(
        follow_redirects=True,
        headers=headers,
        timeout=timeout,
    ) as client:
        results = await asyncio.gather(
            *(_fetch_source(client, source) for source in SOURCES),
            return_exceptions=True,
        )

    items: list[NewsItem] = []
    failed_sources: list[str] = []
    for source, result in zip(SOURCES, results, strict=True):
        if isinstance(result, Exception):
            logger.warning(
                "Could not fetch scam-news feed (source=%s, error_type=%s)",
                source.key,
                type(result).__name__,
            )
            failed_sources.append(source.key)
            continue
        items.extend(result)
    if len(failed_sources) == len(SOURCES):
        raise RuntimeError("All configured scam-news sources are unavailable.")
    return items, failed_sources

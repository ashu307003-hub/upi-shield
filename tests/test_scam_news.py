import asyncio
import unittest
from unittest.mock import patch

from backend.scam_news import (
    MAX_FEED_BYTES,
    NewsSource,
    SOURCES,
    fetch_news_items,
    parse_news_feed,
)


class ScamNewsFeedTests(unittest.TestCase):
    def test_extracts_only_payment_fraud_items_from_allowlisted_source(self):
        source = NewsSource(
            key="test-source",
            name="Example News",
            feed_url="https://example.com/feed.xml",
            allowed_hosts=("example.com",),
        )
        feed = b"""<?xml version="1.0"?>
        <rss version="2.0"><channel>
          <item>
            <title><![CDATA[UPI scam warning: users targeted by fraud]]></title>
            <link>https://example.com/article/upi-scam/123/</link>
            <description><![CDATA[Officials report a digital payment fraud.]]></description>
            <pubDate>Sun, 20 Dec 2026 10:00:00 +0000</pubDate>
            <media:thumbnail xmlns:media="http://search.yahoo.com/mrss/"
              url="https://images.example.com/story.jpg" />
          </item>
          <item>
            <title>Sports headline</title>
            <link>https://example.com/sports/article/456/</link>
            <description>A regular sports story with no payment warning.</description>
          </item>
          <item>
            <title>UPI payment scam warning</title>
            <link>https://not-example.com/article/789/</link>
            <description>Officials report a payment fraud.</description>
          </item>
        </channel></rss>"""

        items = parse_news_feed(source, feed)

        self.assertEqual(len(items), 1)
        self.assertEqual(
            items[0].source_url,
            "https://example.com/article/upi-scam/123/",
        )
        self.assertEqual(items[0].source_name, "Example News")
        self.assertEqual(items[0].published_at.isoformat(), "2026-12-20T10:00:00+00:00")
        self.assertFalse(hasattr(items[0], "image_url"))

    def test_rejects_xml_entity_declarations(self):
        source = SOURCES[0]
        feed = b"""<!DOCTYPE rss [<!ENTITY x "expanded">]>
        <rss><channel><item><title>&x;</title></item></channel></rss>"""

        with self.assertRaisesRegex(ValueError, "document type declaration"):
            parse_news_feed(source, feed)

    def test_rejects_entity_declaration_after_long_xml_whitespace(self):
        source = SOURCES[0]
        feed = (
            b" " * 5000
            + b'<!DOCTYPE rss [<!ENTITY x "expanded">]>'
            + b"<rss><channel><item><title>&x;</title></item></channel></rss>"
        )

        with self.assertRaisesRegex(ValueError, "document type declaration"):
            parse_news_feed(source, feed)

    def test_rejects_oversized_feed(self):
        source = SOURCES[0]

        with self.assertRaisesRegex(ValueError, "size limit"):
            parse_news_feed(source, b"x" * (MAX_FEED_BYTES + 1))

    def test_stops_streaming_when_feed_exceeds_size_limit(self):
        class FakeResponse:
            def __init__(self, url):
                self.url = url

            async def __aenter__(self):
                return self

            async def __aexit__(self, *_):
                return None

            def raise_for_status(self):
                return None

            async def aiter_bytes(self):
                yield b"123"

        class FakeClient:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *_):
                return None

            def stream(self, _method, url):
                return FakeResponse(url)

        with (
            patch("backend.scam_news.MAX_FEED_BYTES", 2),
            patch("backend.scam_news.httpx.AsyncClient", return_value=FakeClient()),
        ):
            with self.assertRaisesRegex(RuntimeError, "All configured"):
                asyncio.run(fetch_news_items())


if __name__ == "__main__":
    unittest.main()

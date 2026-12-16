import socket
import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, Mock, patch

from backend.crawler.app_inspector import _AndroidTools, inspect_apk
from backend.crawler.capture import (
    _block_websocket,
    capture,
    _install_context_guards,
    _validate_destination,
    _validate_url,
)


class CaptureHardeningTests(unittest.IsolatedAsyncioTestCase):
    async def test_capture_waits_for_load_event_without_fixed_delay(self):
        page = SimpleNamespace(
            goto=AsyncMock(return_value=SimpleNamespace(status=200)),
            wait_for_timeout=AsyncMock(),
            screenshot=AsyncMock(),
            content=AsyncMock(return_value="<html></html>"),
            title=AsyncMock(return_value="Test"),
            on=Mock(),
            url="https://allowed.test/",
        )
        context = SimpleNamespace(
            new_page=AsyncMock(return_value=page),
            close=AsyncMock(),
        )
        browser = SimpleNamespace(new_context=AsyncMock(return_value=context))

        with (
            TemporaryDirectory(dir=".") as directory,
            patch("backend.crawler.capture._validate_destination", new_callable=AsyncMock),
            patch("backend.crawler.capture._get_browser", new_callable=AsyncMock, return_value=browser),
            patch("backend.crawler.capture._install_context_guards", new_callable=AsyncMock),
        ):
            result = await capture(
                "https://allowed.test/",
                output_dir=Path(directory),
            )

        page.goto.assert_awaited_once_with(
            "https://allowed.test/",
            timeout=20000,
            wait_until="load",
        )
        page.wait_for_timeout.assert_not_awaited()
        self.assertTrue(result["ok"])

    async def test_context_routes_all_requests_and_blocks_websockets(self):
        context = SimpleNamespace(route=AsyncMock(), route_web_socket=AsyncMock())
        request_handler = AsyncMock()

        await _install_context_guards(context, request_handler)

        context.route.assert_awaited_once_with("**/*", request_handler)
        context.route_web_socket.assert_awaited_once()
        pattern, websocket_handler = context.route_web_socket.await_args.args
        self.assertEqual(pattern, "**/*")

        websocket = SimpleNamespace(close=AsyncMock())
        await websocket_handler(websocket)
        websocket.close.assert_awaited_once_with(
            code=1008,
            reason="WebSocket traffic is disabled during capture",
        )

    async def test_off_allowlist_redirect_target_is_rejected(self):
        with patch(
            "backend.crawler.capture.get_settings",
            return_value=SimpleNamespace(crawl_allowlist="allowed.test"),
        ):
            with self.assertRaisesRegex(ValueError, "crawl allowlist"):
                _validate_url("https://evil.test/final")

    async def test_credentials_and_unsafe_schemes_are_rejected(self):
        with patch(
            "backend.crawler.capture.get_settings",
            return_value=SimpleNamespace(crawl_allowlist="allowed.test"),
        ):
            with self.assertRaisesRegex(ValueError, "credentials"):
                _validate_url("https://user:pass@allowed.test/")
            with self.assertRaisesRegex(ValueError, "http"):
                _validate_url("file:///etc/passwd")

    async def test_private_destination_is_rejected(self):
        private_dns = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 443)),
        ]
        with (
            patch(
                "backend.crawler.capture.get_settings",
                return_value=SimpleNamespace(crawl_allowlist="allowed.test"),
            ),
            patch("backend.crawler.capture.socket.getaddrinfo", return_value=private_dns),
        ):
            with self.assertRaisesRegex(ValueError, "Non-public destination"):
                await _validate_destination("https://allowed.test/")

    async def test_loopback_is_only_allowed_when_configured(self):
        loopback_dns = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 80)),
        ]
        with patch(
            "backend.crawler.capture.get_settings",
            return_value=SimpleNamespace(crawl_allowlist="127.0.0.1"),
        ), patch("backend.crawler.capture.socket.getaddrinfo", return_value=loopback_dns):
            await _validate_destination("http://127.0.0.1/")

        with patch(
            "backend.crawler.capture.get_settings",
            return_value=SimpleNamespace(crawl_allowlist="allowed.test"),
        ), patch("backend.crawler.capture.socket.getaddrinfo", return_value=loopback_dns):
            with self.assertRaisesRegex(ValueError, "Loopback destination"):
                await _validate_destination("http://allowed.test/")

    async def test_dns_resolution_failure_is_explicit(self):
        with (
            patch(
                "backend.crawler.capture.get_settings",
                return_value=SimpleNamespace(crawl_allowlist="allowed.test"),
            ),
            patch(
                "backend.crawler.capture.socket.getaddrinfo",
                side_effect=socket.gaierror("NXDOMAIN"),
            ),
        ):
            with self.assertRaisesRegex(ValueError, "DNS resolution failed"):
                await _validate_destination("https://allowed.test/")


class ApkInspectionHardeningTests(unittest.TestCase):
    def setUp(self):
        self.android_tools_patcher = patch(
            "backend.crawler.app_inspector._find_android_tools",
            return_value=_AndroidTools(None, None, None),
        )
        self.android_tools_patcher.start()

    def tearDown(self):
        self.android_tools_patcher.stop()

    def _write_apk(self, directory: Path, entries: dict[str, bytes]) -> Path:
        apk = directory / "test.apk"
        with zipfile.ZipFile(apk, "w", zipfile.ZIP_DEFLATED) as archive:
            for name, content in entries.items():
                archive.writestr(name, content)
        return apk

    def test_apk_structure_is_reported_without_claiming_authenticity(self):
        with TemporaryDirectory(dir=".") as directory:
            apk = self._write_apk(
                Path(directory),
                {
                    "AndroidManifest.xml": b"manifest",
                    "classes.dex": b"dex",
                    "META-INF/MANIFEST.MF": b"Manifest-Version: 1.0",
                    "META-INF/CERT.RSA": b"signature",
                },
            )
            result = inspect_apk(apk)
            self.assertTrue(result["has_manifest"])
            self.assertEqual(result["dex_files"], 1)
            self.assertTrue(result["signature_markers_present"])
            self.assertEqual(result["signature_verification"], "not_performed")
            self.assertEqual(result["publisher_verification"], "unknown")
            self.assertEqual(result["authenticity_status"], "unknown")

    def test_signature_marker_does_not_verify_apk_authenticity(self):
        with TemporaryDirectory(dir=".") as directory:
            apk = self._write_apk(
                Path(directory),
                {"AndroidManifest.xml": b"manifest", "classes.dex": b"dex"},
            )
            with apk.open("ab") as archive_file:
                archive_file.write(b"APK Sig Block 42")

            result = inspect_apk(apk)

            self.assertTrue(result["has_manifest"])
            self.assertTrue(result["signature_markers_present"])
            self.assertEqual(result["authenticity_status"], "unknown")

    def test_plain_text_rejected_as_non_zip(self):
        with TemporaryDirectory(dir=".") as directory:
            apk = Path(directory) / "invalid.apk"
            apk.write_bytes(b"not a zip")
            with self.assertRaisesRegex(ValueError, "not a valid ZIP"):
                inspect_apk(apk)

    def test_apk_without_signature_markers_is_reported_as_unverified(self):
        with TemporaryDirectory(dir=".") as directory:
            apk = self._write_apk(
                Path(directory),
                {"AndroidManifest.xml": b"manifest", "classes.dex": b"dex"},
            )
            result = inspect_apk(apk)

            self.assertFalse(result["signature_markers_present"])
            self.assertEqual(result["signature_verification"], "not_performed")
            self.assertEqual(result["authenticity_status"], "unknown")

    def test_missing_manifest_is_rejected(self):
        with TemporaryDirectory(dir=".") as directory:
            apk = self._write_apk(
                Path(directory),
                {
                    "classes.dex": b"dex",
                    "META-INF/MANIFEST.MF": b"Manifest-Version: 1.0",
                    "META-INF/CERT.RSA": b"signature",
                },
            )
            with self.assertRaisesRegex(ValueError, "AndroidManifest"):
                inspect_apk(apk)

    def test_uncompressed_archive_size_is_bounded(self):
        with TemporaryDirectory(dir=".") as directory:
            apk = self._write_apk(
                Path(directory),
                {
                    "AndroidManifest.xml": b"manifest",
                    "classes.dex": b"dex",
                    "META-INF/MANIFEST.MF": b"Manifest-Version: 1.0",
                    "META-INF/CERT.RSA": b"signature",
                },
            )
            with patch(
                "backend.crawler.app_inspector.MAX_APK_UNCOMPRESSED_BYTES",
                1,
            ):
                with self.assertRaisesRegex(ValueError, "uncompressed size limit"):
                    inspect_apk(apk)

    def test_archive_member_count_is_bounded(self):
        with TemporaryDirectory(dir=".") as directory:
            apk = self._write_apk(
                Path(directory),
                {
                    "AndroidManifest.xml": b"manifest",
                    "classes.dex": b"dex",
                    "META-INF/MANIFEST.MF": b"Manifest-Version: 1.0",
                    "META-INF/CERT.RSA": b"signature",
                },
            )
            with patch(
                "backend.crawler.app_inspector.MAX_APK_ENTRIES",
                3,
            ):
                with self.assertRaisesRegex(ValueError, "too many archive members"):
                    inspect_apk(apk)


if __name__ == "__main__":
    unittest.main()

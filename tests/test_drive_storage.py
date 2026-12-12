import asyncio
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import httpx

from backend import drive_storage
from backend.drive_storage import (
    DriveStorageError,
    download_screenshot,
    upload_screenshot,
)


class DriveStorageTests(unittest.TestCase):
    def setUp(self):
        drive_storage._TOKEN_CACHE = None
        self.settings = SimpleNamespace(
            screenshot_storage="google_drive",
            google_drive_client_id="client-id",
            google_drive_client_secret="client-secret",
            google_drive_refresh_token="refresh-token",
            google_drive_folder_id="folder-id",
        )

    def _client_factory(self, handler):
        client_type = httpx.AsyncClient
        transport = httpx.MockTransport(handler)

        def create_client(**kwargs):
            return client_type(transport=transport, **kwargs)

        return create_client

    def test_upload_posts_private_screenshot_to_configured_folder(self):
        screenshot_bytes = b"\x89PNG\r\nscreenshot-data"
        upload_request = {}

        def handle_request(request):
            if request.url.host == "oauth2.googleapis.com":
                return httpx.Response(
                    200,
                    json={"access_token": "access-token", "expires_in": 3600},
                )
            upload_request["request"] = request
            return httpx.Response(200, json={"id": "drive-file-id"})

        with tempfile.TemporaryDirectory() as directory:
            screenshot = Path(directory) / "screen.png"
            screenshot.write_bytes(screenshot_bytes)
            with (
                patch("backend.drive_storage.get_settings", return_value=self.settings),
                patch(
                    "backend.drive_storage.httpx.AsyncClient",
                    side_effect=self._client_factory(handle_request),
                ),
            ):
                file_id = asyncio.run(
                    upload_screenshot(str(screenshot), detection_id=42)
                )

        request = upload_request["request"]
        self.assertEqual(file_id, "drive-file-id")
        self.assertEqual(request.url.path, "/upload/drive/v3/files")
        self.assertEqual(
            request.headers["authorization"],
            "Bearer access-token",
        )
        self.assertTrue(
            request.headers["content-type"].startswith("multipart/related; boundary=")
        )
        self.assertIn(b'"parents":["folder-id"]', request.content)
        self.assertIn(b'"name":"detection-42-screenshot.png"', request.content)
        self.assertIn(screenshot_bytes, request.content)

    def test_google_drive_upload_requires_detection_id(self):
        with patch("backend.drive_storage.get_settings", return_value=self.settings):
            with self.assertRaisesRegex(
                DriveStorageError,
                "detection ID is required",
            ):
                asyncio.run(upload_screenshot("missing.png"))

    def test_download_fetches_file_using_private_api_token(self):
        image_bytes = b"\xff\xd8jpeg-data"
        download_request = {}

        def handle_request(request):
            if request.url.host == "oauth2.googleapis.com":
                return httpx.Response(
                    200,
                    json={"access_token": "access-token", "expires_in": 3600},
                )
            download_request["request"] = request
            return httpx.Response(200, content=image_bytes)

        with (
            patch("backend.drive_storage.get_settings", return_value=self.settings),
            patch(
                "backend.drive_storage.httpx.AsyncClient",
                side_effect=self._client_factory(handle_request),
            ),
        ):
            content = asyncio.run(download_screenshot("drive_file-123"))

        self.assertEqual(content, image_bytes)
        request = download_request["request"]
        self.assertEqual(request.headers["authorization"], "Bearer access-token")
        self.assertEqual(request.url.params["alt"], "media")

    def test_invalid_drive_file_id_is_rejected_before_network_access(self):
        with self.assertRaises(DriveStorageError):
            asyncio.run(download_screenshot("../private-file"))

    def test_local_mode_does_not_require_a_screenshot_file(self):
        with patch(
            "backend.drive_storage.get_settings",
            return_value=SimpleNamespace(screenshot_storage="local"),
        ):
            file_id = asyncio.run(upload_screenshot("missing.png"))

        self.assertIsNone(file_id)

    def test_google_drive_mode_requires_all_credentials(self):
        settings = SimpleNamespace(
            screenshot_storage="google_drive",
            google_drive_client_id="",
            google_drive_client_secret="client-secret",
            google_drive_refresh_token="refresh-token",
            google_drive_folder_id="folder-id",
        )
        with patch("backend.drive_storage.get_settings", return_value=settings):
            with self.assertRaisesRegex(DriveStorageError, "credentials are incomplete"):
                asyncio.run(download_screenshot("drive_file-123"))


if __name__ == "__main__":
    unittest.main()

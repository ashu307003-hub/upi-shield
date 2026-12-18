import io
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from fastapi import HTTPException
from PIL import Image

from backend.main import (
    app,
    _read_limited_upload,
    _validate_screenshot_content,
    inspect_app,
)


class UploadSecurityTests(unittest.IsolatedAsyncioTestCase):
    async def test_upload_read_is_bounded_and_file_is_closed_on_oversize(self):
        upload = type(
            "FakeUpload",
            (),
            {
                "read": AsyncMock(return_value=b"123456"),
                "close": AsyncMock(),
            },
        )()

        with self.assertRaises(HTTPException) as raised:
            await _read_limited_upload(upload, 5, "APK")

        self.assertEqual(raised.exception.status_code, 413)
        upload.read.assert_awaited_once_with(6)
        upload.close.assert_awaited_once_with()

    def test_valid_image_format_is_verified_from_content(self):
        image_buffer = io.BytesIO()
        Image.new("RGB", (2, 2), color="white").save(image_buffer, format="PNG")

        suffix = _validate_screenshot_content(image_buffer.getvalue(), "image/png")

        self.assertEqual(suffix, ".png")

    def test_mismatched_or_invalid_image_content_is_rejected(self):
        image_buffer = io.BytesIO()
        Image.new("RGB", (2, 2), color="white").save(image_buffer, format="PNG")

        with self.assertRaises(HTTPException) as raised:
            _validate_screenshot_content(image_buffer.getvalue(), "image/jpeg")
        self.assertEqual(raised.exception.status_code, 400)

        with self.assertRaises(HTTPException):
            _validate_screenshot_content(b"not an image", "image/png")

    def test_screenshot_upload_does_not_require_a_website_address(self):
        operation = app.openapi()["paths"]["/analyze-upload"]["post"]
        schema_ref = operation["requestBody"]["content"]["multipart/form-data"][
            "schema"
        ]["$ref"]
        schema_name = schema_ref.rsplit("/", 1)[-1]
        required_fields = app.openapi()["components"]["schemas"][schema_name][
            "required"
        ]

        self.assertIn("screenshot", required_fields)
        self.assertNotIn("url", required_fields)

    async def test_non_admin_cannot_inspect_server_apk_paths(self):
        with patch("backend.main._is_admin_user", return_value=False):
            with self.assertRaises(HTTPException) as raised:
                await inspect_app(
                    "server.apk",
                    SimpleNamespace(),
                    access=SimpleNamespace(id=1),
                )

        self.assertEqual(raised.exception.status_code, 403)


if __name__ == "__main__":
    unittest.main()

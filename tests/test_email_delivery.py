import base64
from email import policy
from email.parser import BytesParser
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

import httpx

from backend.auth import _send_email
from backend.takedown.emailer import send_report


class GmailApiEmailDeliveryTests(unittest.TestCase):
    def setUp(self):
        self.settings = SimpleNamespace(
            email_provider="gmail_api",
            gmail_client_id="test-client-id",
            gmail_client_secret="test-client-secret",
            gmail_refresh_token="test-refresh-token",
            report_from_email="sender@example.com",
            smtp_host="localhost",
            smtp_port=2525,
            smtp_username="",
            smtp_password="",
            smtp_starttls=False,
            smtp_use_ssl=False,
        )

    def test_sends_email_through_gmail_api_with_oauth_refresh(self):
        token_response = Mock()
        token_response.json.return_value = {"access_token": "test-access-token"}
        send_response = Mock()
        send_response.status_code = 200
        with (
            patch("backend.auth.get_settings", return_value=self.settings),
            patch(
                "backend.auth.httpx.post",
                side_effect=[token_response, send_response],
            ) as post,
            self.assertLogs("backend.auth", level="INFO") as logs,
        ):
            _send_email("recipient@example.com", "Subject", "Hello <there>")

        self.assertEqual(post.call_count, 2)
        post.assert_any_call(
            "https://oauth2.googleapis.com/token",
            data={
                "client_id": "test-client-id",
                "client_secret": "test-client-secret",
                "refresh_token": "test-refresh-token",
                "grant_type": "refresh_token",
            },
            timeout=15,
        )
        send_call = post.call_args_list[1]
        self.assertEqual(
            send_call.args[0],
            "https://gmail.googleapis.com/gmail/v1/users/me/messages/send",
        )
        self.assertEqual(
            send_call.kwargs["headers"],
            {"Authorization": "Bearer test-access-token"},
        )
        raw_message = send_call.kwargs["json"]["raw"]
        padding = "=" * (-len(raw_message) % 4)
        message = BytesParser(policy=policy.default).parsebytes(
            base64.urlsafe_b64decode(raw_message + padding)
        )
        self.assertEqual(message["From"], "UPI Shield <sender@example.com>")
        self.assertEqual(message["To"], "recipient@example.com")
        self.assertEqual(message["Subject"], "Subject")
        self.assertEqual(message.get_content(), "Hello <there>\n")
        token_response.raise_for_status.assert_called_once_with()
        send_response.raise_for_status.assert_called_once_with()
        self.assertIn(
            "Gmail API accepted email request (HTTP 200)",
            logs.output[0],
        )

    def test_requires_refresh_token_without_attempting_a_request(self):
        self.settings.gmail_refresh_token = ""
        with (
            patch("backend.auth.get_settings", return_value=self.settings),
            patch("backend.auth.httpx.post") as post,
        ):
            with self.assertRaisesRegex(RuntimeError, "GMAIL_REFRESH_TOKEN"):
                _send_email("recipient@example.com", "Subject", "Body")

        post.assert_not_called()

    def test_reports_oauth_http_status_without_exposing_credentials(self):
        response = httpx.Response(
            401,
            json={
                "error": "invalid_grant",
                "error_description": self.settings.gmail_client_secret,
            },
            request=httpx.Request("POST", "https://oauth2.googleapis.com/token"),
        )
        with (
            patch("backend.auth.get_settings", return_value=self.settings),
            patch(
                "backend.auth.httpx.post",
                side_effect=httpx.HTTPStatusError(
                    "unauthorized",
                    request=response.request,
                    response=response,
                ),
            ),
            self.assertLogs("backend.auth", level="WARNING") as logs,
        ):
            with self.assertRaisesRegex(
                RuntimeError,
                "Google OAuth token request returned HTTP 401 \\(invalid_grant\\)",
            ) as error:
                _send_email("recipient@example.com", "Subject", "Body")

        self.assertNotIn(self.settings.gmail_client_secret, str(error.exception))
        self.assertIn("HTTP 401 (invalid_grant)", logs.output[0])
        self.assertNotIn(self.settings.gmail_client_secret, logs.output[0])
        self.assertNotIn("recipient@example.com", logs.output[0])

    def test_reports_gmail_api_http_status_without_exposing_email_data(self):
        token_response = Mock()
        token_response.json.return_value = {"access_token": "test-access-token"}
        response = httpx.Response(
            403,
            json={"error": self.settings.gmail_client_secret},
            request=httpx.Request(
                "POST",
                "https://gmail.googleapis.com/gmail/v1/users/me/messages/send",
            ),
        )
        with (
            patch("backend.auth.get_settings", return_value=self.settings),
            patch(
                "backend.auth.httpx.post",
                side_effect=[
                    token_response,
                    httpx.HTTPStatusError(
                        "forbidden",
                        request=response.request,
                        response=response,
                    ),
                ],
            ),
            self.assertLogs("backend.auth", level="WARNING") as logs,
        ):
            with self.assertRaisesRegex(
                RuntimeError,
                "Gmail API email request returned HTTP 403",
            ):
                _send_email(
                    "recipient@example.com",
                    "Subject",
                    "Body",
                )

        self.assertIn("Gmail API email request returned HTTP 403", logs.output[0])
        self.assertNotIn(self.settings.gmail_client_secret, logs.output[0])
        self.assertNotIn("recipient@example.com", logs.output[0])

    def test_smtp_provider_remains_supported(self):
        self.settings.email_provider = "smtp"
        with (
            patch("backend.auth.get_settings", return_value=self.settings),
            patch("backend.auth.SMTP") as smtp,
        ):
            _send_email("recipient@example.com", "Subject", "Body")

        smtp.assert_called_once_with("localhost", 2525, timeout=15)
        message = smtp.return_value.__enter__.return_value.send_message.call_args.args[0]
        self.assertEqual(message["To"], "recipient@example.com")
        self.assertEqual(message.get_content(), "Body\n")


class ReportEmailDeliveryTests(unittest.TestCase):
    def test_report_uses_the_configured_shared_email_provider(self):
        with patch("backend.takedown.emailer._send_email") as send_email:
            send_report("recipient@example.com", "Report", "Details")

        send_email.assert_called_once_with(
            "recipient@example.com",
            "Report",
            "Details",
        )


if __name__ == "__main__":
    unittest.main()

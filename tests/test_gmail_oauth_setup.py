import base64
import hashlib
import json
from pathlib import Path
import threading
import tempfile
import unittest
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import urlopen

from scripts.gmail_oauth_setup import (
    REDIRECT_URI,
    OAuthCallbackHandler,
    OAuthCallbackServer,
    build_authorization_url,
    create_pkce_pair,
    read_web_client,
    write_credentials_file,
)
from scripts.google_drive_oauth_setup import DRIVE_SCOPE, EXPECTED_EMAIL


class GmailOAuthSetupTests(unittest.TestCase):
    def test_pkce_challenge_matches_verifier(self):
        verifier, challenge = create_pkce_pair()
        expected = base64.urlsafe_b64encode(
            hashlib.sha256(verifier.encode("ascii")).digest()
        ).rstrip(b"=").decode()
        self.assertEqual(challenge, expected)

    def test_authorization_url_requests_offline_gmail_send_access(self):
        url = build_authorization_url("client-id", "state-value", "challenge-value")
        query = parse_qs(urlsplit(url).query)
        self.assertEqual(query["client_id"], ["client-id"])
        self.assertEqual(query["redirect_uri"], [REDIRECT_URI])
        self.assertEqual(query["scope"], ["https://www.googleapis.com/auth/gmail.send"])
        self.assertEqual(query["access_type"], ["offline"])
        self.assertEqual(query["state"], ["state-value"])
        self.assertNotIn("client_secret", query)

    def test_authorization_url_supports_drive_scope_and_account_hint(self):
        url = build_authorization_url(
            "client-id",
            "state-value",
            "challenge-value",
            scope=DRIVE_SCOPE,
            login_hint=EXPECTED_EMAIL,
        )
        query = parse_qs(urlsplit(url).query)

        self.assertEqual(query["scope"], [DRIVE_SCOPE])
        self.assertEqual(query["login_hint"], ["upisheild03@gmail.com"])

    def test_callback_server_stays_open_until_completion_page_loads(self):
        with OAuthCallbackServer(
            ("127.0.0.1", 0),
            OAuthCallbackHandler,
        ) as server:
            server.expected_state = "state-value"
            server.callback_event = threading.Event()
            server.authorization_code = None
            server.authorization_failed = False
            server.callback_received = False
            server_thread = threading.Thread(
                target=server.serve_forever,
                daemon=True,
            )
            server_thread.start()
            try:
                callback_query = urlencode(
                    {"state": "state-value", "code": "authorization-code"}
                )
                callback_url = (
                    f"http://127.0.0.1:{server.server_address[1]}"
                    f"/callback?{callback_query}"
                )
                with urlopen(callback_url) as response:
                    self.assertIn(b"Authorization received", response.read())
                self.assertTrue(server.callback_event.is_set())
                self.assertEqual(server.authorization_code, "authorization-code")
            finally:
                server.shutdown()
                server_thread.join(timeout=3)

    def test_read_web_client_requires_local_redirect_uri(self):
        client_data = {
            "web": {
                "client_id": "client-id",
                "client_secret": "client-secret",
                "redirect_uris": [REDIRECT_URI],
            }
        }
        with tempfile.TemporaryDirectory() as directory:
            client_path = Path(directory) / "client.json"
            client_path.write_text(json.dumps(client_data), encoding="utf-8")
            self.assertEqual(
                read_web_client(client_path), ("client-id", "client-secret")
            )

            client_data["web"]["redirect_uris"] = [
                "https://developers.google.com/oauthplayground"
            ]
            client_path.write_text(json.dumps(client_data), encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "authorized redirect URIs"):
                read_web_client(client_path)

    def test_credentials_file_is_created_without_overwriting(self):
        with tempfile.TemporaryDirectory() as directory:
            output_path = Path(directory) / "credentials.env"
            write_credentials_file(
                output_path,
                "client-id",
                "client-secret",
                "refresh-token",
                "sender@example.com",
            )
            content = output_path.read_text(encoding="utf-8")
            self.assertIn("GMAIL_REFRESH_TOKEN=refresh-token", content)
            with self.assertRaises(FileExistsError):
                write_credentials_file(
                    output_path,
                    "other-client-id",
                    "other-client-secret",
                    "other-refresh-token",
                    "sender@example.com",
                )


if __name__ == "__main__":
    unittest.main()

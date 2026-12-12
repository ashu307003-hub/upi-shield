import base64
import hashlib
import json
import os
import secrets
import threading
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import cast
from urllib.parse import parse_qs, urlsplit


AUTHORIZATION_URL = "https://accounts.google.com/o/oauth2/v2/auth"
TOKEN_URL = "https://oauth2.googleapis.com/token"
REDIRECT_URI = "http://127.0.0.1:8765/callback"
GMAIL_SEND_SCOPE = "https://www.googleapis.com/auth/gmail.send"
OUTPUT_PATH = Path.home() / "upi-shield-gmail-api.env"


def create_pkce_pair() -> tuple[str, str]:
    verifier = base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode()
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode("ascii")).digest()
    ).rstrip(b"=").decode()
    return verifier, challenge


def build_authorization_url(
    client_id: str,
    state: str,
    code_challenge: str,
    scope: str = GMAIL_SEND_SCOPE,
    login_hint: str = "",
) -> str:
    query = urllib.parse.urlencode(
        {
            "client_id": client_id,
            "redirect_uri": REDIRECT_URI,
            "response_type": "code",
            "scope": scope,
            "access_type": "offline",
            "prompt": "consent",
            "include_granted_scopes": "true",
            "state": state,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
        }
    )
    if login_hint:
        query = f"{query}&{urllib.parse.urlencode({'login_hint': login_hint})}"
    return f"{AUTHORIZATION_URL}?{query}"


def read_web_client(path: Path) -> tuple[str, str]:
    try:
        client_data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as error:
        raise RuntimeError("Could not read the OAuth client JSON file.") from error

    web_client = client_data.get("web") if isinstance(client_data, dict) else None
    if not isinstance(web_client, dict):
        raise RuntimeError(
            "The JSON file must be for a Web application OAuth client."
        )

    client_id = web_client.get("client_id")
    client_secret = web_client.get("client_secret")
    redirect_uris = web_client.get("redirect_uris", [])
    if not isinstance(client_id, str) or not client_id:
        raise RuntimeError("The OAuth client JSON has no client ID.")
    if not isinstance(client_secret, str) or not client_secret:
        raise RuntimeError("The OAuth client JSON has no client secret.")
    if not isinstance(redirect_uris, list) or REDIRECT_URI not in redirect_uris:
        raise RuntimeError(
            f"Add {REDIRECT_URI} to the OAuth client's authorized redirect URIs."
        )
    return client_id, client_secret


class OAuthCallbackServer(ThreadingHTTPServer):
    expected_state: str
    callback_event: threading.Event
    authorization_code: str | None = None
    authorization_failed: bool = False
    callback_received: bool = False


class OAuthCallbackHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        server = cast(OAuthCallbackServer, self.server)
        request = urlsplit(self.path)

        if request.path == "/complete":
            if not server.callback_received:
                self._respond(400, b"Authorization callback was not received.")
                return
            if server.authorization_failed:
                self._respond(
                    200,
                    b"Authorization did not complete. You can close this tab.",
                )
            else:
                self._respond(
                    200,
                    b"Authorization received. You can close this tab.",
                )
            server.callback_event.set()
            return
        if request.path != "/callback":
            self._respond(404, b"Not found.")
            return

        query = parse_qs(request.query)
        state = query.get("state", [""])[0]
        if not secrets.compare_digest(state, server.expected_state):
            self._respond(400, b"Authorization state did not match.")
            return

        server.callback_received = True
        code = query.get("code", [""])[0]
        if code:
            server.authorization_code = code
        else:
            server.authorization_failed = True
        self.send_response(303)
        self.send_header("Location", "/complete")
        self.end_headers()

    def log_message(self, format_string: str, *args):
        return

    def _respond(self, status: int, body: bytes):
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.end_headers()
        self.wfile.write(body)


def get_authorization_code(
    client_id: str,
    scope: str = GMAIL_SEND_SCOPE,
    login_hint: str = "",
) -> tuple[str, str]:
    state = secrets.token_urlsafe(32)
    verifier, challenge = create_pkce_pair()
    authorization_url = build_authorization_url(
        client_id,
        state,
        challenge,
        scope=scope,
        login_hint=login_hint,
    )

    with OAuthCallbackServer(("127.0.0.1", 8765), OAuthCallbackHandler) as server:
        server.expected_state = state
        server.callback_event = threading.Event()
        server.authorization_code = None
        server.authorization_failed = False
        server.callback_received = False
        server_thread = threading.Thread(target=server.serve_forever, daemon=True)
        server_thread.start()
        try:
            if not webbrowser.open(authorization_url, new=1, autoraise=True):
                print("Open this Google authorization URL in your browser:")
                print(authorization_url)
            print("Waiting up to 5 minutes for Google authorization...")
            if not server.callback_event.wait(timeout=300):
                raise RuntimeError("Authorization timed out.")
            if server.authorization_failed or not server.authorization_code:
                raise RuntimeError("Google authorization was denied or incomplete.")
            return server.authorization_code, verifier
        finally:
            server.shutdown()
            server_thread.join(timeout=3)


def exchange_code(
    client_id: str, client_secret: str, code: str, verifier: str
) -> str:
    form_data = urllib.parse.urlencode(
        {
            "code": code,
            "client_id": client_id,
            "client_secret": client_secret,
            "redirect_uri": REDIRECT_URI,
            "grant_type": "authorization_code",
            "code_verifier": verifier,
        }
    ).encode("ascii")
    request = urllib.request.Request(
        TOKEN_URL,
        data=form_data,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )

    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            token_data = json.loads(response.read())
    except urllib.error.HTTPError as error:
        raise RuntimeError(
            f"Google's token endpoint returned HTTP {error.code}."
        ) from None
    except (urllib.error.URLError, json.JSONDecodeError, UnicodeDecodeError):
        raise RuntimeError("Could not complete the Google token exchange.") from None

    refresh_token = (
        token_data.get("refresh_token") if isinstance(token_data, dict) else None
    )
    if not isinstance(refresh_token, str) or not refresh_token:
        raise RuntimeError(
            "Google did not return a refresh token. Confirm consent and try again."
        )
    return refresh_token


def write_credentials_file(
    path: Path,
    client_id: str,
    client_secret: str,
    refresh_token: str,
    sender_email: str,
) -> None:
    values = {
        "EMAIL_PROVIDER": "gmail_api",
        "GMAIL_CLIENT_ID": client_id,
        "GMAIL_CLIENT_SECRET": client_secret,
        "GMAIL_REFRESH_TOKEN": refresh_token,
        "REPORT_FROM_EMAIL": sender_email,
    }
    if any("\n" in value or "\r" in value for value in values.values()):
        raise ValueError("Credential values must not contain line breaks.")

    content = "".join(f"{key}={value}\n" for key, value in values.items())
    file_descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(file_descriptor, "w", encoding="utf-8") as credential_file:
        credential_file.write(content)


def main() -> int:
    raw_path = input("Path to the downloaded OAuth client JSON: ").strip().strip('"')
    client_path = Path(raw_path).expanduser()
    sender_email = input("Gmail address to use as the sender: ").strip()
    if not sender_email:
        raise RuntimeError("A sender Gmail address is required.")

    client_id, client_secret = read_web_client(client_path)
    code, verifier = get_authorization_code(client_id)
    refresh_token = exchange_code(client_id, client_secret, code, verifier)
    write_credentials_file(
        OUTPUT_PATH, client_id, client_secret, refresh_token, sender_email
    )
    print(f"Credentials saved to {OUTPUT_PATH}")
    print("The file contains secrets. Copy them privately to Render, then delete it.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, RuntimeError, ValueError) as error:
        raise SystemExit(f"OAuth setup failed: {error}") from None

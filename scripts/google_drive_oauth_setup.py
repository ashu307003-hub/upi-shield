import json
import os
from pathlib import Path
import urllib.error
import urllib.parse
import urllib.request

if __package__:
    from .gmail_oauth_setup import (
        exchange_code,
        get_authorization_code,
        read_web_client,
    )
else:
    from gmail_oauth_setup import (
        exchange_code,
        get_authorization_code,
        read_web_client,
    )


EXPECTED_EMAIL = "upisheild03@gmail.com"
DRIVE_SCOPE = "https://www.googleapis.com/auth/drive.file openid email"
TOKEN_URL = "https://oauth2.googleapis.com/token"
USERINFO_URL = "https://openidconnect.googleapis.com/v1/userinfo"
FOLDER_URL = "https://www.googleapis.com/drive/v3/files?fields=id"
OUTPUT_PATH = Path.home() / "upi-shield-google-drive.env"


def _read_json_response(request: urllib.request.Request) -> dict:
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            payload = json.loads(response.read())
    except urllib.error.HTTPError as error:
        raise RuntimeError(
            f"Google returned HTTP {error.code} during Drive setup."
        ) from None
    except (urllib.error.URLError, json.JSONDecodeError, UnicodeDecodeError):
        raise RuntimeError("Could not complete Google Drive setup.") from None
    if not isinstance(payload, dict):
        raise RuntimeError("Google returned an invalid response during Drive setup.")
    return payload


def refresh_access_token(
    client_id: str,
    client_secret: str,
    refresh_token: str,
) -> str:
    form_data = urllib.parse.urlencode(
        {
            "client_id": client_id,
            "client_secret": client_secret,
            "refresh_token": refresh_token,
            "grant_type": "refresh_token",
        }
    ).encode("ascii")
    request = urllib.request.Request(
        TOKEN_URL,
        data=form_data,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    access_token = _read_json_response(request).get("access_token")
    if not isinstance(access_token, str) or not access_token:
        raise RuntimeError("Google did not return an access token.")
    return access_token


def authorized_account_email(access_token: str) -> str:
    request = urllib.request.Request(
        USERINFO_URL,
        headers={"Authorization": f"Bearer {access_token}"},
    )
    email = _read_json_response(request).get("email")
    if not isinstance(email, str) or not email:
        raise RuntimeError("Google did not return the authorized account email.")
    return email


def create_screenshot_folder(access_token: str) -> str:
    request = urllib.request.Request(
        FOLDER_URL,
        data=json.dumps(
            {
                "name": "UPI Shield Screenshots",
                "mimeType": "application/vnd.google-apps.folder",
            }
        ).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {access_token}",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    folder_id = _read_json_response(request).get("id")
    if not isinstance(folder_id, str) or not folder_id:
        raise RuntimeError("Google Drive did not return the screenshot folder ID.")
    return folder_id


def write_credentials_file(
    path: Path,
    client_id: str,
    client_secret: str,
    refresh_token: str,
    folder_id: str,
) -> None:
    values = {
        "SCREENSHOT_STORAGE": "google_drive",
        "GOOGLE_DRIVE_CLIENT_ID": client_id,
        "GOOGLE_DRIVE_CLIENT_SECRET": client_secret,
        "GOOGLE_DRIVE_REFRESH_TOKEN": refresh_token,
        "GOOGLE_DRIVE_FOLDER_ID": folder_id,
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
    client_id, client_secret = read_web_client(client_path)
    code, verifier = get_authorization_code(
        client_id,
        scope=DRIVE_SCOPE,
        login_hint=EXPECTED_EMAIL,
    )
    refresh_token = exchange_code(client_id, client_secret, code, verifier)
    access_token = refresh_access_token(
        client_id,
        client_secret,
        refresh_token,
    )

    account_email = authorized_account_email(access_token)
    if account_email.casefold() != EXPECTED_EMAIL.casefold():
        raise RuntimeError(
            f"Authorized {account_email}; sign in as {EXPECTED_EMAIL} and run setup again."
        )

    folder_id = create_screenshot_folder(access_token)
    write_credentials_file(
        OUTPUT_PATH,
        client_id,
        client_secret,
        refresh_token,
        folder_id,
    )
    print(f"Drive access confirmed for {account_email}.")
    print(f"Screenshot folder created in Drive; credentials saved to {OUTPUT_PATH}.")
    print("Copy the values privately to Render, then delete this local credentials file.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, RuntimeError, ValueError) as error:
        raise SystemExit(f"Google Drive setup failed: {error}") from None

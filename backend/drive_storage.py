import asyncio
import json
import logging
import mimetypes
from pathlib import Path
import re
import time
import uuid
from urllib.parse import quote

import httpx

from .config import get_settings


logger = logging.getLogger(__name__)
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_DRIVE_FILES_URL = "https://www.googleapis.com/drive/v3/files"
GOOGLE_DRIVE_UPLOAD_URL = "https://www.googleapis.com/upload/drive/v3/files"
SCREENSHOT_TYPES = {
    ".jpeg": "image/jpeg",
    ".jpg": "image/jpeg",
    ".png": "image/png",
    ".webp": "image/webp",
}
FILE_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]+$")
_TOKEN_CACHE: tuple[tuple[str, str, str], str, float] | None = None
_TOKEN_LOCK = asyncio.Lock()


class DriveStorageError(RuntimeError):
    pass


class DriveFileNotFoundError(DriveStorageError):
    pass


def _drive_credentials() -> tuple[str, str, str, str]:
    settings = get_settings()
    credentials = (
        settings.google_drive_client_id,
        settings.google_drive_client_secret,
        settings.google_drive_refresh_token,
        settings.google_drive_folder_id,
    )
    if not all(credentials):
        raise DriveStorageError(
            "Google Drive storage is enabled but its Render credentials are incomplete."
        )
    return credentials


async def _access_token() -> str:
    global _TOKEN_CACHE
    credentials = _drive_credentials()
    client_id, client_secret, refresh_token, _ = credentials
    cache_key = (client_id, client_secret, refresh_token)
    now = time.monotonic()
    if _TOKEN_CACHE and _TOKEN_CACHE[0] == cache_key and _TOKEN_CACHE[2] > now:
        return _TOKEN_CACHE[1]

    async with _TOKEN_LOCK:
        now = time.monotonic()
        if _TOKEN_CACHE and _TOKEN_CACHE[0] == cache_key and _TOKEN_CACHE[2] > now:
            return _TOKEN_CACHE[1]

        try:
            async with httpx.AsyncClient(timeout=20) as client:
                response = await client.post(
                    GOOGLE_TOKEN_URL,
                    data={
                        "client_id": client_id,
                        "client_secret": client_secret,
                        "refresh_token": refresh_token,
                        "grant_type": "refresh_token",
                    },
                )
                response.raise_for_status()
                payload = response.json()
        except httpx.HTTPStatusError as error:
            logger.exception("Google Drive access-token refresh failed.")
            raise DriveStorageError(
                f"Google Drive rejected the configured credentials (HTTP {error.response.status_code})."
            ) from error
        except httpx.RequestError as error:
            logger.exception("Could not reach Google Drive to refresh the access token.")
            raise DriveStorageError("Could not reach Google Drive.") from error
        except ValueError as error:
            logger.exception("Google Drive returned an invalid token response.")
            raise DriveStorageError(
                "Google Drive returned an invalid token response."
            ) from error

        token = payload.get("access_token") if isinstance(payload, dict) else None
        expires_in = payload.get("expires_in") if isinstance(payload, dict) else None
        if (
            not isinstance(token, str)
            or not token
            or not isinstance(expires_in, (int, float))
            or expires_in <= 0
        ):
            raise DriveStorageError("Google Drive returned invalid access-token details.")
        _TOKEN_CACHE = (
            cache_key,
            token,
            time.monotonic() + max(0, expires_in - 60),
        )
        return token


def _multipart_upload(
    filename: str,
    content_type: str,
    content: bytes,
    folder_id: str,
) -> tuple[str, bytes]:
    boundary = f"upi-shield-{uuid.uuid4().hex}"
    metadata = {
        "name": filename,
        "mimeType": content_type,
        "parents": [folder_id],
    }
    body = (
        f"--{boundary}\r\n"
        "Content-Type: application/json; charset=UTF-8\r\n\r\n"
    ).encode("ascii")
    body += json.dumps(metadata, separators=(",", ":")).encode("utf-8")
    body += (
        f"\r\n--{boundary}\r\n"
        f"Content-Type: {content_type}\r\n\r\n"
    ).encode("ascii")
    body += content
    body += f"\r\n--{boundary}--\r\n".encode("ascii")
    return boundary, body


async def upload_screenshot(
    path: str,
    detection_id: int | None = None,
) -> str | None:
    settings = get_settings()
    if settings.screenshot_storage == "local":
        return None
    if detection_id is None or detection_id < 1:
        raise DriveStorageError(
            "A detection ID is required for Google Drive screenshot uploads."
        )

    screenshot_path = Path(path)
    content_type = SCREENSHOT_TYPES.get(screenshot_path.suffix.lower())
    if content_type is None:
        raise DriveStorageError("Screenshot file type is not supported for Drive storage.")
    try:
        content = await asyncio.to_thread(screenshot_path.read_bytes)
    except OSError as error:
        raise DriveStorageError("Screenshot file is unavailable for Drive upload.") from error

    access_token = await _access_token()
    _, _, _, folder_id = _drive_credentials()
    boundary, body = _multipart_upload(
        f"detection-{detection_id}-screenshot{screenshot_path.suffix.lower()}",
        content_type,
        content,
        folder_id,
    )
    try:
        async with httpx.AsyncClient(timeout=45) as client:
            response = await client.post(
                f"{GOOGLE_DRIVE_UPLOAD_URL}?uploadType=multipart&fields=id",
                content=body,
                headers={
                    "Authorization": f"Bearer {access_token}",
                    "Content-Type": f"multipart/related; boundary={boundary}",
                },
            )
            response.raise_for_status()
            payload = response.json()
    except httpx.HTTPStatusError as error:
        logger.exception("Google Drive screenshot upload failed.")
        raise DriveStorageError(
            f"Google Drive rejected the screenshot upload (HTTP {error.response.status_code})."
        ) from error
    except httpx.RequestError as error:
        logger.exception("Could not reach Google Drive to upload a screenshot.")
        raise DriveStorageError("Could not reach Google Drive.") from error
    except ValueError as error:
        logger.exception("Google Drive returned an invalid upload response.")
        raise DriveStorageError("Google Drive returned an invalid upload response.") from error

    file_id = payload.get("id") if isinstance(payload, dict) else None
    if not isinstance(file_id, str) or not file_id:
        raise DriveStorageError("Google Drive did not return a screenshot file ID.")
    return file_id


async def download_screenshot(file_id: str) -> bytes:
    if not FILE_ID_PATTERN.fullmatch(file_id):
        raise DriveStorageError("The stored Google Drive file ID is invalid.")

    access_token = await _access_token()
    try:
        async with httpx.AsyncClient(timeout=45) as client:
            response = await client.get(
                f"{GOOGLE_DRIVE_FILES_URL}/{quote(file_id, safe='')}?alt=media",
                headers={"Authorization": f"Bearer {access_token}"},
            )
            if response.status_code == 404:
                raise DriveFileNotFoundError(
                    "The screenshot file no longer exists in Google Drive."
                )
            response.raise_for_status()
            return response.content
    except DriveFileNotFoundError:
        raise
    except httpx.HTTPStatusError as error:
        logger.exception("Google Drive screenshot download failed.")
        raise DriveStorageError(
            f"Google Drive rejected the screenshot download (HTTP {error.response.status_code})."
        ) from error
    except httpx.RequestError as error:
        logger.exception("Could not reach Google Drive to download a screenshot.")
        raise DriveStorageError("Could not reach Google Drive.") from error

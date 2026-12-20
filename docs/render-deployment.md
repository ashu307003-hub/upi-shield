# Deploying UPI Shield on Render

## 1. Create the Blueprint

Push the repository to GitHub, open the Render dashboard, choose **New > Blueprint**,
and connect this repository. Render reads `render.yaml` and creates:

- `upi-shield-api` as a Docker web service
- `upi-shield-web` as a Next.js web service
- `upi-shield-db` as PostgreSQL

Render checks `/health/live`, a fast process-liveness endpoint that does not
wait on external services. The website is built from `frontend/` and is
configured to use the API's public URL.
The API image includes Tesseract OCR for screenshot text extraction. Deep image
embeddings are optional and are not installed in the standard Render image.
The evaluation endpoint's labeled examples and fixture files are bundled in the
image so dashboard test results remain available after deployment.
The image also includes Java and Android SDK Build Tools for APK signature
checks. Reference coverage is limited to the curated signer data in the
repository; an unmatched APK is reported as unknown, not automatically fake or
safe.

## 2. Configure the API

Set these environment variables in the `upi-shield-api` service:

- `FRONTEND_ORIGINS`: exact HTTPS origin of the deployed Next.js dashboard
- `BROWSER_EXTENSION_ORIGINS`: comma-separated extension origins, if used
- `EMAIL_PROVIDER`: `gmail_api` on Render Free
- `GMAIL_CLIENT_ID`, `GMAIL_CLIENT_SECRET`, `GMAIL_REFRESH_TOKEN`: Google OAuth credentials (keep them secret)
- `REPORT_FROM_EMAIL`: Gmail address authorized for sending
- `NEWS_REFRESH_TOKEN`: unique random secret for the scheduled news-refresh workflow

Only `upisheild03@gmail.com` can use admin tools. This identity is fixed in the
backend; `ADMIN_EMAIL` and `ADMIN_EMAILS` environment variables are ignored.

Enable the Gmail API in Google Cloud, configure the OAuth consent screen, and
create a Web application OAuth client with
`http://127.0.0.1:8765/callback` as an authorized redirect URI. If the OAuth app
is in Testing mode, add the sender mailbox under Google Auth Platform → Audience
→ Test users. Run `python scripts\gmail_oauth_setup.py`, enter the downloaded
client JSON path, and authorize the sending Gmail account in the browser. The
helper listens only on localhost and exchanges the authorization code directly
with Google; do not use OAuth Playground. It saves the environment values to
`~/upi-shield-gmail-api.env` without printing secrets. Copy them privately into
Render's environment settings, then delete the local file and downloaded JSON.
Set `REPORT_FROM_EMAIL` to the authorized Gmail address or its “Send mail as”
alias. Store all OAuth credentials in Render's environment settings, never in
the repository. If the OAuth app is left in Testing mode, Gmail-scope refresh
tokens can expire after seven days; publish the app as required for ongoing use.

The API uses the Gmail HTTPS API, so it works on Render Free without SMTP
ports. For local development or a paid host that permits SMTP, set
`EMAIL_PROVIDER=smtp` and configure `SMTP_HOST`, `SMTP_PORT`,
`SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_STARTTLS`, and `SMTP_USE_SSL`.

`DATABASE_URL` is supplied by Render from the PostgreSQL database. The backend
converts standard `postgres://` and `postgresql://` URLs to the asyncpg driver.

## Scheduled UPI safety digest

Generate a random `NEWS_REFRESH_TOKEN` locally, configure it as an environment
variable on the Render API service, and add the same value as a GitHub Actions
repository secret with that name. Do not commit the value. The
`Scheduled UPI safety digest` workflow checks approved RSS feeds at 06:00 and
18:00 Asia/Kolkata time (00:30 and 12:30 UTC); GitHub may delay scheduled
runs. It stores matching source headlines as unverified, sends confirmed
subscribers a digest only when new items are found, and shows an original
UPI Shield illustration rather than reusing a publisher image without a
license. The workflow can be run manually from GitHub Actions after both
secrets are configured.

## 3. Deploy and verify the API

After the first deployment, open:

```text
https://<api-service>.onrender.com/health
```

Confirm `database` and `postgres` are healthy. Then open `/docs` and verify the
password reset routes are present.

## Persisting screenshots in Google Drive

Render's local filesystem is temporary, so screenshots stored under
`data/captures` can disappear after a deployment or restart. To keep new
screenshots, UPI Shield can store them in a private Google Drive folder and
stream them through authenticated API routes. Old screenshots whose local files
have already disappeared cannot be recovered from their database records alone.
New files are named `detection-{id}-screenshot.{extension}` using the detection
record ID, so each Drive image can be matched to its database record.

1. In Google Cloud Console, choose or create a project and enable the Google
   Drive API.
2. Configure the OAuth consent screen and add `upisheild03@gmail.com` as a test
   user if the app is in Testing mode.
3. Create a Web application OAuth client and add
   `http://127.0.0.1:8765/callback` as an authorized redirect URI. Download its
   client JSON file.
4. From the repository root, run `python scripts\google_drive_oauth_setup.py`.
   Sign in as `upisheild03@gmail.com` when Google opens. The helper verifies the
   account, creates a private `UPI Shield Screenshots` folder, and saves the
   settings to `~/upi-shield-google-drive.env`.
5. Copy the values from that local file into the `upi-shield-api` Render
   environment. Set `SCREENSHOT_STORAGE=google_drive` and add
   `GOOGLE_DRIVE_CLIENT_ID`, `GOOGLE_DRIVE_CLIENT_SECRET`,
   `GOOGLE_DRIVE_REFRESH_TOKEN`, and `GOOGLE_DRIVE_FOLDER_ID`. Redeploy the API
   after saving the environment.

The local env file contains secrets. Do not commit or send it; remove it after
the Render values are configured. The Drive files remain private: the website
does not receive public Drive links, and the API checks the signed-in user's
access before returning an image. OAuth apps left in Testing mode may issue
refresh tokens that expire after seven days; publish the consent configuration
as appropriate for ongoing use.

## 4. Configure and verify the dashboard

After Render creates both web services, copy the dashboard's public HTTPS
origin into `FRONTEND_ORIGINS` on the API service and redeploy the API. The
website service is configured with `NEXT_PUBLIC_API_URL`; if the API's public
hostname differs from the value in `render.yaml`, update that variable and
redeploy the website.

## 5. Configure clients

- Enter the API origin in the browser-extension popup.
- Enter the API origin alone in the Android app.
- Do not append `/health`, `/docs`, or another route.
- Add the extension ID origin to `BROWSER_EXTENSION_ORIGINS`.

## Password reset

Forgot-password emails require a working email provider. The reset endpoint
returns a privacy-preserving generic response, but a real account receives an
email containing a one-time reset link or code. Open the web reset page on the
deployed dashboard; in the Android app, enter the one-time code from the email.

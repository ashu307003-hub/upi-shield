# UPI Shield — Defensive Payment-Brand Abuse Detection

UPI Shield is an end-to-end defensive platform for discovering, collecting, scoring and investigating suspected fake UPI/payment pages and applications in **authorized environments only**.

## Current working pipeline

```text
Authorized URL / analyst screenshot
        ↓
Discovery / Capture
        ↓
Screenshot + DOM + network evidence
        ↓
Visual pHash + OCR
        ↓
Behavioral DOM analysis
        ↓
URL + DNS + TLS + RDAP intelligence
        ↓
Explainable multi-signal risk score
        ↓
PostgreSQL detection record
        ↓
Analyst dashboard / evidence report
        ↓
PDF evidence / takedown report
        ↓
Labelled evaluation metrics
```

## Stack

- **Frontend:** Next.js 16, React 19, TypeScript
- **API:** FastAPI, Pydantic
- **Database:** PostgreSQL 16 / SQLAlchemy async
- **Queue/cache:** Redis 7 / Celery scaffold
- **Capture:** Playwright
- **Detection:** pHash, Tesseract OCR, DOM/behavioral signals, URL/DNS/TLS/RDAP intelligence
- **Reports:** ReportLab

## Start locally

### Quick bootstrap

Use the project bootstrap helper to validate the environment and start the local infrastructure:

```powershell
python scripts/start_local.py --check
python scripts/start_local.py
```

The helper creates an ignored `.env` with fresh, strong local credentials if
needed, validates existing `.env` values without displaying them, checks Docker,
and starts the Compose services. If existing credentials are missing or weak,
the helper reports only the affected variable names; update them in `.env`.
Host-published service ports bind to `127.0.0.1`, and Redis requires a password.

### 1. Infrastructure

```powershell
docker compose up -d
docker compose ps
```

### 2. Environment

The bootstrap creates `.env` automatically. Do not copy `.env.example` over an
existing `.env`: the example intentionally contains empty secret fields, while
the bootstrap generates distinct PostgreSQL, Redis, admin API, and MFA
encryption secrets. Keep `.env` private and never commit or share it. The
`MFA_ENCRYPTION_KEY` protects email sign-in code hashes and authentication
rate-limit keys.

### 3. Backend

```powershell
python -m pip install -r requirements.txt
python -m playwright install chromium
python -m uvicorn backend.main:app --reload
```

Open `http://localhost:8000/docs`.

The production Docker image includes Tesseract OCR. For local OCR, install the
Tesseract executable for your operating system; without it, screenshot checks
continue with an explicit OCR warning. Deep image embeddings are optional and
are not installed in the standard deployment image. Install
`requirements-ml.txt` only when intentionally enabling the experimental CNN or
deep-embedding pipeline.

### 4. Frontend

```powershell
cd frontend
npm install
npm run dev
```

Open `http://localhost:3000`.

On Windows, keep the repository outside OneDrive-synchronized folders when
building. OneDrive file placeholders under `frontend/.next` can make Next.js
fail to remove build output with `EPERM`; move the repository to a local
non-synced directory before building.

The frontend opens at the sign-in screen. Create an analyst account with a name,
email address, country-coded mobile number, and password. The account stays
inactive until its email is confirmed. For local development, SMTP messages are
captured by Mailpit at `http://localhost:8025`; open the confirmation message
there and follow its link. Login notifications are also sent through SMTP.
Each successful sign-in email includes the UTC login time and source IP address.
Use **Forgot password?** on the sign-in screen to email a one-time reset link;
the same flow is available from the Android sign-in screen. Reset the password
in the web page opened by the link, or enter the one-time code from the email
in the Android app. Then sign in again with the new password.
When running behind a reverse proxy, configure Uvicorn's
`--forwarded-allow-ips` with only the trusted proxy addresses and configure the
proxy to overwrite forwarded client-IP headers.

### Chrome / Edge click-time link protection

The unpacked extension in `extension/` pauses clicked external web links and
shows a report before opening them. The API checks saved threat-intelligence
indicators, prior UPI Shield detections, and URL-text heuristics; the report
includes a 0–100 **risk score, not a probability**, and the signals that
contributed to it. Known or heuristic risk signals produce a warning with a
continue option. A link with no known match is reported as unknown/low-signal,
not as confirmed safe or not fraudulent. This click-time check does not inspect
the page contents, payment request, QR code, or payee/recipient and cannot stop
or reverse a payment.

Checks require a signed-in dashboard session and an extension origin allowed by
the configured API. Clicked URLs are sent to the configured UPI Shield API for
reputation lookup; only use an API instance you trust.

1. In Chrome or Edge, open `chrome://extensions` or `edge://extensions`, enable
   Developer mode, and choose **Load unpacked**. Select the repository's
   `extension` folder.
2. Copy the extension ID shown by the browser and allow its origin in the
   backend: set `BROWSER_EXTENSION_ORIGINS=chrome-extension://<extension-id>`
   in the backend environment. For Edge, use its extension ID; if using both
   browsers, comma-separate both extension origins. Restart or redeploy the API.
3. Open the extension popup and enter the trusted API base address (for example,
   `http://localhost:8000` locally or the API's HTTPS URL when deployed). Save
   it, then sign in to the dashboard connected to that same backend.

The extension checks clicked external anchor links in Chrome/Edge. Directly
typing a URL, opening a link inside another desktop/mobile application, and
links not represented by ordinary page anchors are not checked. Cross-
application payment protection needs a separate platform-specific app or OS
integration.

### Android mobile app

The Expo app in `mobile/` uses the website's green-and-light visual style and
provides a mobile dashboard, saved website checks, profile
details, and admin tools for approved admin accounts. It also supports pasted
or shared links and native QR scanning. QR-embedded web links use the URL
reputation check; supported `upi://pay` QR codes check the payee address against
threat-intelligence data. The report shows a risk signal score, not a
probability, and an unmatched payee is not verified safe. The app does not
initiate payments, inspect bank-app transactions, or verify a displayed payee
name with the payment network. One-time mobile link and QR checks are shown on
the phone but are not added to the saved detection queue. Account registration
and student ID-card upload remain web-dashboard workflows.

The phone must use a publicly reachable HTTPS backend; `localhost` on Android
means the phone, not the development PC. Create and verify the analyst account
through the web dashboard first. The app's **Create an account** button opens
the dashboard registration form in the browser. Both `EXPO_PUBLIC_API_URL` and
`EXPO_PUBLIC_WEB_URL` are required build-time settings. Copy
`mobile/.env.example` to `mobile/.env` and set both to the appropriate HTTP(S)
origins before building. The app displays a configuration error rather than
silently choosing a production endpoint when either value is missing or invalid.
These public endpoint values are bundled into the app and are not secrets. Sign
in directly in the app; the mobile app stores the session token with Android
secure storage.

#### Deploying on Render

The root `Dockerfile` packages the FastAPI backend, Chromium used by browser
checks, and Tesseract OCR. Deep image embeddings remain optional and are not
installed in the standard Render image. The repository includes `render.yaml`
for a Render Blueprint containing the API web service and PostgreSQL database.

In Render, create a new Blueprint from this repository and review the environment
variables. Set `FRONTEND_ORIGINS` to the exact HTTPS web-dashboard origin and
set `EMAIL_PROVIDER=gmail_api`, `GMAIL_CLIENT_ID`, `GMAIL_CLIENT_SECRET`,
`GMAIL_REFRESH_TOKEN`, and `REPORT_FROM_EMAIL` in the API service's environment.
Set a unique, strong `MFA_ENCRYPTION_KEY` in the API service's environment as
well (generate it with Render's secret-value generator where available). Keep
the Render-managed `DATABASE_URL` and all OAuth/encryption secrets private. If
you separately enable Redis in production, configure its credentials explicitly
and use an authenticated Redis URL; local Compose credentials are not production
credentials.
Enable the Gmail API in Google Cloud, configure OAuth consent, and create a
Web application OAuth client with this authorized redirect URI:
`http://127.0.0.1:8765/callback`. If the OAuth app is in Testing mode, add the
sender mailbox under Google Auth Platform → Audience → Test users. Run
`python scripts\gmail_oauth_setup.py`, enter the downloaded client JSON path,
and authorize the sender mailbox in the browser. The helper uses a localhost
callback and exchanges the authorization code directly with Google; do not use
OAuth Playground. It saves the environment values to
`~/upi-shield-gmail-api.env` without printing secrets. Copy them privately into
Render's environment settings, then delete the local file and downloaded JSON.
Set `REPORT_FROM_EMAIL` to that mailbox address, or to an address configured as
its Gmail “Send mail as” alias. Render Free can use Gmail's HTTPS API without
SMTP ports. The first
`FRONTEND_ORIGINS` entry is used for links sent by email, so it must be the
reachable dashboard URL rather than `localhost`.
Store OAuth secrets only in Render's environment settings, never in source
control. If the Google OAuth consent screen remains in Testing mode, refresh
tokens for Gmail scopes can expire after seven days; configure and publish the
OAuth app as required for ongoing use.

### Scheduled UPI safety news digest

The public Scam advisories page lists source-linked UPI/payment-fraud headlines
as **unverified reports**, separate from moderator-verified advisories. The
mobile app exposes the same public feed from its Updates tab and sign-in screen.
The scheduled importer checks the Reserve Bank of India RSS feed twice daily;
headlines are linked to their original source and are not presented as
confirmed scam findings. Confirmed
newsletter subscribers receive one digest when a scheduled run finds new
matching stories. Empty digests are not sent.

To enable the schedule, generate a unique random value locally (for example,
with `python -c "import secrets; print(secrets.token_urlsafe(32))"`), set it as
`NEWS_REFRESH_TOKEN` on the Render API service, and add the same value as a
GitHub Actions repository secret named `NEWS_REFRESH_TOKEN`. Never commit or
paste the value into chat. The `Scheduled UPI safety digest` workflow runs at
06:00 and 18:00 Asia/Kolkata time (GitHub cron is UTC) and can also be started
manually from Actions. Scheduled runners can be delayed; the times are targets,
not a real-time guarantee. The source refresh token is distinct from the Gmail
OAuth credentials.

Third-party article text and images are not republished. News cards show the
source headline, attribution, link, and an original UPI Shield illustration.
Only add publisher images after confirming an explicit reuse/embedding license.

An API success means the mail provider accepted the request; it does not
guarantee delivery to the inbox. The API logs provider acceptance or delivery
errors without logging recipient addresses or credentials. If Gmail accepts a
message but it does not arrive, check the sender mailbox's Sent folder and the
recipient's spam folder. Password-reset requests intentionally return a generic
success response even when no matching account exists; check the Render API
logs for delivery errors before requesting another reset.

PostgreSQL is required. Redis can be omitted for an initial mobile test, but
background crawl jobs will be unavailable. After the API deploys, check
`https://<api-service>.onrender.com/health`, then set
`NEXT_PUBLIC_API_URL` to the API origin when building the dashboard. Set the
mobile API and web origins in `mobile/.env` before building the APK; users do
not enter endpoint addresses in the app.

To run the app on a USB-connected Android phone in development mode on Windows:

```powershell
cd mobile
npm ci
$env:JAVA_HOME = "C:\Program Files\Android\Android Studio\jbr"
$env:ANDROID_HOME = "$env:LOCALAPPDATA\Android\Sdk"
$env:ANDROID_SDK_ROOT = $env:ANDROID_HOME
npm run android
```

This builds and installs the debug app and starts Metro. Android debug variants
do not include the JavaScript bundle, so the APK produced by
`npm run build:android:debug` is not standalone and will not open correctly
without Metro. For a standalone, debug-signed testing APK, use
`npm run build:android:release`; it is still for testing only, not a Play Store
release. Do not use demo builds for payments. Production distribution requires
a private signing key and a secure distribution channel.

If Metro reports `EINVAL` while reading files under a OneDrive-synced project,
run the app from a non-synced local copy of the `mobile` folder.

For local SMTP testing with Mailpit, keep `EMAIL_PROVIDER=smtp` and configure
`SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_STARTTLS`,
and `SMTP_USE_SSL` as appropriate. Render Free uses Gmail's HTTPS API rather
than Gmail SMTP because outbound SMTP ports are blocked.

Accounts are stored in PostgreSQL, passwords are scrypt-hashed, and browser
sessions use a seven-day HttpOnly cookie. Only `upisheild03@gmail.com` can
access `/admin`; this owner identity is fixed in the backend and cannot be
changed through environment variables. Other
registered users remain ordinary analysts. Admin APIs enforce this check on
every request, independently of dashboard navigation. The dashboard and
captured evidence require an active session, and admin records require an
allowlisted session. Page-view analytics store aggregate route counts only;
they do not persist visitor IP addresses, cookies, or identifiers.

Users sign in at `/login`; the owner signs in at `/admin/login`. The admin
login endpoint rejects non-owner accounts before starting MFA, and the owner
account is routed to the admin portal. Other accounts use the analyst
workspace. After the password, a six-digit sign-in code is sent to the
account's registered email address, even when the user entered their mobile
number. Codes expire after five minutes and are single-use. The email provider
must be configured and reachable for sign-in to complete.

Registration and sign-in require an account type: student or working
professional. Student profiles include their institution, academic session,
department, course, year of study, and a required PNG, JPEG, or PDF student ID
card upload (maximum 5 MB). Professional profiles include employer, department,
job title, employment type, and employee ID. The profile page shows the signed-in
user's details and provides a private student ID download. ID cards are stored
under `data/private_ids/`, excluded from version control, and served only to
their signed-in owner. The sidebar provides profile, sign-out, and switch-account
actions; switching accounts signs out before returning to sign-in.

Activity events are retained for `ACTIVITY_RETENTION_DAYS` (180 by default).
Account profiles, detection records, screenshots, and evidence files are not
deleted by that activity-log cleanup and require a separate retention policy.
Registration is open to anyone who can reach the application, so deploy behind
HTTPS, set `FRONTEND_ORIGINS` to the exact frontend origin, and add an invitation
or organization policy before exposing it publicly.

## Automated checks

The GitHub Actions workflow runs backend tests, web tests and production build,
mobile tests and static checks, Android JavaScript export, and an API Docker
image build. It does not publish or deploy the image.

Run the same checks locally:

```powershell
python -m pip install -r requirements.txt pytest aiosqlite
python -m pytest -q

cd frontend
npm ci
npm test
npm run build
cd ..

cd mobile
npm ci
npm test
npx tsc --noEmit
npm run lint
npx expo-doctor
npx expo export --platform android
cd ..

docker build --tag upi-shield-api:ci .
```

## Availability on free hosting

Render's free services can sleep after inactivity, so the first API request may
take longer or fail while the service starts. Web and mobile clients retry a
failed read request once, but never automatically repeat a write that could
create duplicate records. This improves recovery but cannot guarantee instant
or uninterrupted service; that requires an always-on host.

## Black-box test plan

See [the black-box test plan](./docs/BLACK_BOX_TEST_PLAN.md) for user-facing
test cases, setup, expected results, and safe execution guidance for the web
dashboard, Android app, and browser extension.

## Safe end-to-end demo

The repository includes a synthetic local training page at:

```text
data/test-pages/upi-payment-simulation.html
```

Serve it locally in a separate terminal:

```powershell
python -m http.server 8765 --directory data/test-pages --bind 127.0.0.1
```

Then use the dashboard target:

```text
http://127.0.0.1:8765/upi-payment-simulation.html
```

The page contains synthetic training-only fields and must never be used with real credentials. UPI Shield's crawl allowlist defaults to localhost/127.0.0.1 so accidental remote crawling is not enabled by default.

The API reuses its Chromium browser process between captures while keeping each
capture in a separate browser context. DNS, TLS, and RDAP enrichment also run
concurrently because they are independent lookups.

Active DNS, TLS, and RDAP lookups run only for URLs inside `CRAWL_ALLOWLIST`.
Screenshot uploads for other URLs still receive visual and lexical analysis,
without making network connections to the submitted host. Captured HTML
evidence is served as a download rather than executable page content.

## Main API

- `POST /auth/register` — create an account and send an email confirmation link
- `POST /auth/verify` — confirm an account email address
- `POST /auth/resend-verification` — request another confirmation email
- `POST /auth/forgot-password` — request a one-time password reset email. The
  response stays generic across account status, ambiguous identifiers,
  throttling, and delivery outcomes; delivery failures are logged server-side.
- `POST /auth/reset-password` — set a new password using the emailed token or code
- `POST /auth/login` — sign in and start a session
- `GET /auth/me` — read the active analyst session
- `POST /auth/logout` — revoke the current session
- `POST /mobile/auth/login` — sign in to the Android app and issue a bearer session
- `POST /mobile/auth/logout` — revoke an Android app bearer session
- `GET /mobile/dashboard` — authenticated mobile dashboard summary
- `POST /mobile/captures` — save a website check for the signed-in mobile analyst
- `POST /mobile/check-qr` — assess QR web links or UPI payee indicators
- `GET /reference/payment-providers` — read the source-attributed provider directory
- `POST /analytics/visit` — record an aggregate page-view route
- `GET /admin/overview` — read admin-only account, visit, login, and feature metrics
- `GET /admin/users` — read admin-only account profiles and login counts
- `GET /admin/activity` — read admin-only audit events and stored results
- `GET /health` — database health
- `GET /health/live` — process liveness probe used by Render
- `GET /detections` — detection queue
- `POST /browser/check` — authenticated URL reputation check for the extension
- `POST /captures` — authorized capture + scoring
- `POST /analyze-upload` — screenshot-only analyst analysis
- `POST /discover` — authorized discovery queue ingestion
- `POST /apps/inspect` — static APK structure and, when Android SDK Build Tools
  and Java are available, cryptographic signature checks against curated
  package/signer references. A match does not establish app safety; permissions
  and runtime behavior are not analyzed.
- `GET /evaluation` — labelled precision/recall/F1/FPR
- `GET /reports?section=all` — download a full PDF report; choose `summary`,
  `checks`, `brands`, or `evaluation` for a section report
- `GET /detections/{id}` — evidence detail
- `GET /detections/{id}/report` — PDF evidence report
- `POST /community/feedback` — submit private product feedback
- `POST /community/scam-reports` — submit a private report with optional image evidence
- `GET /community/showcase` — list feedback explicitly approved for public display
- `GET /community/alerts` — list moderator-published, source-linked advisories
- `POST /community/newsletter/subscribe` — request an email subscription
- `POST /community/newsletter/confirm` — confirm an email subscription
- `POST /community/newsletter/unsubscribe` — unsubscribe using the email token
- `/admin/community/*` — owner-only submission review, evidence, and alert publishing

The API image precomputes the fixed evaluation dataset during its build so
dashboard requests return metrics without rescoring screenshots at runtime.

### Community feedback and advisories

The public website provides `/about`, `/community`, and `/alerts`; the
authenticated admin portal has a Community moderation queue. Feedback stays
private unless the sender opts in and an administrator publishes moderator-edited
text. Scam reports and uploaded screenshots remain private; accepted JPEG, PNG,
and WebP files are re-encoded as JPEG, and evidence is available only through
the admin-only API. Uploaded images are limited to 4 MB and 16 megapixels.

Administrators publish alerts only with an HTTPS source URL. Newsletter
subscriptions use email confirmation and a signed unsubscribe link. Confirmed
subscribers are emailed when an administrator publishes a new alert; there is
no scheduled daily digest or claim of complete, real-time scam coverage.
Configure the existing email provider, `MFA_ENCRYPTION_KEY`, and
`FRONTEND_ORIGINS` for production use. Configure submission and evidence
retention before launch; the application does not currently enforce an
automatic retention period for these records.

`POST /discover` accepts a `source` label of up to 100 characters (default:
`analyst_report`). Custom labels are supported; surrounding whitespace is
trimmed and control characters are rejected. The `urls` must still be within
the configured `CRAWL_ALLOWLIST`.

APK signer verification uses `aapt` and `apksigner.jar` from the Android SDK
Build Tools, plus Java. Set `ANDROID_SDK_ROOT` (or `ANDROID_HOME`) if the SDK is
not in the standard location. Without these tools the API reports verification
as not performed. The Google Pay reference is based on one user-provided,
Play-installed APK copy, not a publisher-maintained registry; an unmatched APK
is unknown, not automatically fake. A matching signature does not establish
that the app is safe.

## Risk model

The baseline score combines:

- visual similarity: 45%
- behavioral indicators: 35%
- domain intelligence: 20%

The dashboard exposes component scores and reasons so an analyst can challenge or validate a verdict. A single indicator is not treated as proof of maliciousness.

## Provider reference data

The India-first provider directory is maintained in
`backend/reference_data/india_payment_providers.json` and is served by
`GET /reference/payment-providers`. Every verified domain or UPI handle links
to a dated source record. Candidate UPI suffixes without an official source are
shown as unverified and are excluded from matching. The directory is a
curated snapshot, not an exhaustive or live registry; provider metadata is
bundled with the API image and updates take effect after a new deployment.

A matching domain or UPI handle is attribution evidence only. It does not
establish NPCI/RBI approval, authenticate an installed app, verify a website
page, redirect, payment request, UPI recipient, or account owner, and it does
not lower a risk score. Unknown providers remain unknown, not safe. Entries
without a source supporting that specific provider or product association
remain unverified and excluded from matching. A verified app/provider name
does not automatically verify its UPI suffix. The directory is not refreshed
by runtime scraping. It does not train a machine-learning model; it provides
reviewable reference data for explanations and reporting.

## Security boundary

Only crawl or analyze systems where you have authorization or where the activity is explicitly permitted. Do not enter, collect, or transmit real UPI PINs, OTPs, banking passwords, session cookies, payment credentials or funds. Treat collected indicators as sensitive threat-intelligence data and protect access to them.

## Production roadmap

1. Move captures/evidence to object storage with signed URLs.
2. Run Playwright in an isolated worker sandbox with egress controls.
3. Add CT/TI ingestion adapters behind a queue.
4. Add calibrated ML/embedding models and a labelled training set.
5. Add domain/hosting/ASN enrichment providers under approved API contracts.
6. Define account, detection, and evidence retention policies.
7. Add evidence integrity hashes, container image scanning, and deployment manifests.

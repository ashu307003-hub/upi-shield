# UPI Shield build status

## Working in the supplied repository

- Docker PostgreSQL 16 / Neo4j 5 / Redis 7 configuration
- FastAPI service with Swagger
- Next.js analyst dashboard
- PostgreSQL persistence
- Neo4j graph observations and fallback graph projection
- Playwright authorized capture pipeline
- Screenshot upload analysis
- pHash visual similarity against local brand references
- Optional Tesseract OCR extraction
- Behavioral DOM analysis for forms, sensitive fields, redirects, iframes and external resources
- URL lexical intelligence
- DNS resolution
- TLS certificate metadata and SHA-256 fingerprint
- RDAP domain registration enrichment for public domains
- Explainable weighted risk scoring
- Detection detail/evidence viewer
- PDF evidence/takedown report
- Static APK metadata inspection, including upload endpoint
- Labelled evaluation with precision, recall, F1 and false-positive rate
- Campaign/infrastructure graph

## Current validation (local, 2026-12-20)

- Backend: 161 tests and 23 subtests passed, including configured-origin CORS and password-reset privacy checks.
- Web: 4 API-client recovery tests passed; the Next.js production build generated all 21 pages successfully.
- Mobile: 14 tests passed; TypeScript, lint, Expo Doctor (20/20), and Android JavaScript export passed. The focused network-recovery tests passed 5/5.
- Docker Compose PostgreSQL, Neo4j, Redis, and Mailpit services were healthy. The API image built locally and returned HTTP 200 for liveness and API docs.
- On a Samsung SM-M115F using the debug app and local API, account recovery, sign-in/MFA, dashboard, logout/re-login, local website analysis, QR scanning, and payment-screenshot text review were exercised. Authenticated capture and dashboard requests returned HTTP 200. Screenshot review reports visible wording only; it cannot verify that funds arrived.
- The local API was stopped briefly for an approved offline test. The app showed a fetch-related error; after API restart, the quick-link check succeeded and all local API, website, and Metro endpoints returned HTTP 200.
- The Windows test environment initially lacked the declared `pytesseract` package and Tesseract executable. Both were installed locally; synthetic receipt text was recognized. The Dockerfile already installs Tesseract. No project dependency manifest change was needed.
- Website sign-in/MFA completed locally; `/auth/me`, `/detections`, and `/evaluation` returned HTTP 200 after sign-in.
- GitHub Actions passed on `main` at commit `9d0e9f3`: backend tests, web tests/build, mobile tests/typecheck/lint/Expo Doctor/Android JavaScript export, and Docker image build.
- A standalone APK build remains unverified: Metro hit `EINVAL` in the OneDrive workspace, and a temporary-copy retry later failed in native CMake. Device verification used the debug variant with Metro from a temporary non-synced copy.

## Live service status

- Commit `9d0e9f3` was pushed to `main` and manually deployed to the existing Render web and API services. Both deployments succeeded; no Blueprint sync or database changes were performed.
- Post-deployment `/health/live` and `/health` returned HTTP 200; `/health` reported the PostgreSQL database connected. A configured-origin CORS preflight for `/detections` returned HTTP 200 with the expected allow-origin header.
- The production website, getting-started page, Privacy, Terms, and Android download page returned HTTP 200. A browser check loaded the updated getting-started page and fetched API health successfully.
- The Android download page links to the existing v1.1.3 debug-signed test APK (download responds HTTP 200). This is not a Play Store release and was not built from commit `9d0e9f3`.
- The services remain on Render's free plan by user choice. Cold starts and intermittent availability are still possible; client recovery cannot make a sleeping service always-on.

## Important limitation

A production-quality deep-learning classifier/embedding model cannot honestly be claimed from the current small labelled dataset. The delivered system therefore exposes deterministic pHash/OCR/behavioral/domain features and an explainable score. A trained embedding/classifier should be added only after a substantially larger labelled corpus is collected and split by campaign/time to avoid leakage.

## Remaining work

- Complete the standalone Android APK build; the tested device build required Metro.
- Complete remaining cases in `docs/BLACK_BOX_TEST_PLAN.md`.
- Replace legal placeholders with operator-approved Terms and Privacy details before public use.
- Consider Celery workers, object storage with evidence hashes, campaign clustering, and stronger model training as later scale-up work.

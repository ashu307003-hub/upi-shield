from typing import Literal, TypedDict


class AdminWorkItem(TypedDict):
    id: str
    title: str
    area: str
    kind: Literal["feature", "completed", "follow_up"]
    priority: Literal["high", "medium", "low"] | None
    status: Literal[
        "complete",
        "implemented",
        "open",
        "in_progress",
        "blocked",
        "needs_verification",
        "audit",
    ]
    verification: Literal["confirmed", "partial", "pending", "blocked"]
    summary: str
    evidence: str
    acceptance_criteria: tuple[str, ...]


ADMIN_WORK_ITEMS: tuple[AdminWorkItem, ...] = (
    {
        "id": "feature-account-lifecycle",
        "title": "Account registration, verification, and recovery",
        "area": "Authentication",
        "kind": "feature",
        "priority": None,
        "status": "implemented",
        "verification": "partial",
        "summary": (
            "The user portal supports registration, email confirmation, and "
            "password recovery. A tester previously reported a missing "
            "registration email, so end-to-end delivery is not yet confirmed."
        ),
        "evidence": (
            "Registration, verification, resend, and reset routes are present; "
            "automated authentication and email-delivery tests exist."
        ),
        "acceptance_criteria": (
            "Confirm registration email delivery with a test mailbox.",
            "Verify valid, expired, and reused confirmation/reset links or codes.",
        ),
    },
    {
        "id": "feature-email-otp",
        "title": "Email-code sign-in",
        "area": "Authentication",
        "kind": "feature",
        "priority": None,
        "status": "implemented",
        "verification": "confirmed",
        "summary": (
            "After password verification, sign-in sends a one-time code to the "
            "account email. The admin sign-in flow was confirmed working by the "
            "owner on December 16, 2026."
        ),
        "evidence": (
            "The owner confirmed successful admin sign-in in this conversation; "
            "the backend challenge expires after five minutes."
        ),
        "acceptance_criteria": (
            "Continue using a fresh email code for each sign-in challenge.",
            "Complete normal-user and email-delivery regression checks.",
        ),
    },
    {
        "id": "feature-admin-access",
        "title": "Separate user and owner-admin portals",
        "area": "Access control",
        "kind": "feature",
        "priority": None,
        "status": "implemented",
        "verification": "partial",
        "summary": (
            "The admin sign-in and protected admin API are separate from the "
            "user portal. Only the fixed owner email is allowlisted."
        ),
        "evidence": (
            "Backend tests cover owner-only login and admin endpoint rejection; "
            "the owner confirmed admin sign-in works. A fresh production test "
            "with a normal account remains outstanding."
        ),
        "acceptance_criteria": (
            "Verify a normal user is denied at the admin page and every admin API.",
            "Verify the same normal user can still use the user portal.",
        ),
    },
    {
        "id": "feature-website-checks",
        "title": "Website risk checks and evidence capture",
        "area": "Website analysis",
        "kind": "feature",
        "priority": None,
        "status": "implemented",
        "verification": "pending",
        "summary": (
            "The web portal supports website checks and saved evidence, with "
            "risk signals presented as assessments rather than proof of safety."
        ),
        "evidence": (
            "Website check and capture routes and dashboard pages are present; "
            "no full production black-box run has been recorded."
        ),
        "acceptance_criteria": (
            "Test authorized reachable and unavailable URLs.",
            "Check invalid input, upload limits, saved results, and error states.",
        ),
    },
    {
        "id": "feature-screenshots",
        "title": "Screenshot analysis and storage",
        "area": "Evidence",
        "kind": "feature",
        "priority": None,
        "status": "implemented",
        "verification": "pending",
        "summary": (
            "Screenshot upload, analysis, and private evidence retrieval are "
            "implemented; production storage behavior still needs an end-to-end check."
        ),
        "evidence": (
            "Upload-security, visual-fallback, and Drive-storage test modules exist."
        ),
        "acceptance_criteria": (
            "Test supported, damaged, and oversized image fixtures.",
            "Verify the signed-in user can retrieve only authorized evidence.",
        ),
    },
    {
        "id": "feature-qr-links",
        "title": "QR, payment-link, and shared-link checks",
        "area": "Mobile safety checks",
        "kind": "feature",
        "priority": None,
        "status": "implemented",
        "verification": "pending",
        "summary": (
            "The mobile client can inspect QR content and shared links without "
            "starting a payment."
        ),
        "evidence": (
            "Mobile QR and browser-link API routes and app screens are present; "
            "real-device black-box results are not recorded."
        ),
        "acceptance_criteria": (
            "Test benign web-link QR, dummy UPI payee, invalid QR, and camera denial.",
            "Confirm no check navigates to a payment or initiates one.",
        ),
    },
    {
        "id": "feature-apk-analysis",
        "title": "APK structure and signer-reference analysis",
        "area": "Android app analysis",
        "kind": "feature",
        "priority": None,
        "status": "implemented",
        "verification": "partial",
        "summary": (
            "APK structure inspection and curated signer-reference checks are "
            "implemented. An unknown reference is not proof an APK is fake or safe."
        ),
        "evidence": (
            "APK inspector tests exist; a current 1.0.0 APK was built locally and "
            "its v2 signature verified. The APK is debug-signed, and installation "
            "on a separate physical device has not been tested."
        ),
        "acceptance_criteria": (
            "Test valid, malformed, unknown-signer, and invalid-signature fixtures.",
            "Install the APK on a separate physical device and test first launch.",
            "Create and use a private release keystore before public distribution.",
        ),
    },
    {
        "id": "feature-detections-reports",
        "title": "Saved detections, history, and reports",
        "area": "User records",
        "kind": "feature",
        "priority": None,
        "status": "implemented",
        "verification": "pending",
        "summary": (
            "Users can view saved checks and generate reports; record ownership "
            "and report behavior need the planned end-to-end pass."
        ),
        "evidence": (
            "Report routes and report, ownership, and admin test modules are present."
        ),
        "acceptance_criteria": (
            "Verify one user's records and reports are not exposed to another user.",
            "Test report contents, downloads, empty states, and service errors.",
        ),
    },
    {
        "id": "feature-provider-graph",
        "title": "Provider references and website connection graph",
        "area": "Threat intelligence",
        "kind": "feature",
        "priority": None,
        "status": "implemented",
        "verification": "partial",
        "summary": (
            "The product includes provider-reference information and graph "
            "connections. The last production health check reported Neo4j unavailable."
        ),
        "evidence": (
            "Provider and graph code and tests exist; production graph availability "
            "has not been restored or confirmed optional."
        ),
        "acceptance_criteria": (
            "Resolve the Neo4j health status or confirm documented degraded behavior.",
            "Verify provider sources, unknown matches, graph results, and empty states.",
        ),
    },
    {
        "id": "feature-mobile-app",
        "title": "Android mobile client",
        "area": "Mobile app",
        "kind": "feature",
        "priority": None,
        "status": "implemented",
        "verification": "partial",
        "summary": (
            "The app includes sign-in, dashboard, checks, QR scanning, connections, "
            "profile, and admin tools. A current APK is available for internal "
            "testing; installation on a separate phone remains unverified."
        ),
        "evidence": (
            "Mobile tests and TypeScript checks passed; Android release assembly "
            "succeeded and the APK contains the production API configuration. "
            "No physical phone was attached for an install test."
        ),
        "acceptance_criteria": (
            "Install the current tester APK on a clean Android device.",
            "Exercise sign-in, checks, QR, session expiry, and admin-role boundaries.",
        ),
    },
    {
        "id": "feature-browser-extension",
        "title": "Browser extension link checks",
        "area": "Browser extension",
        "kind": "feature",
        "priority": None,
        "status": "implemented",
        "verification": "pending",
        "summary": (
            "The click-time link-check extension is present; its current package "
            "and installation flow have not been verified on a tester's machine."
        ),
        "evidence": (
            "Extension-related source/package and black-box test cases exist; "
            "no separate-system install result is recorded."
        ),
        "acceptance_criteria": (
            "Install the current package in supported Chrome and Edge versions.",
            "Verify configured API, signed-in behavior, warnings, and offline errors.",
        ),
    },
    {
        "id": "feature-admin-analytics",
        "title": "Admin account and activity overview",
        "area": "Administration",
        "kind": "feature",
        "priority": None,
        "status": "implemented",
        "verification": "pending",
        "summary": (
            "The current Admin tools dashboard summarizes accounts, page views, "
            "sign-ins, detections, and recent activity. It is an overview, not the "
            "full feature-status catalog."
        ),
        "evidence": (
            "Admin overview, user, and activity routes and dashboard UI are present."
        ),
        "acceptance_criteria": (
            "Verify counts, empty states, retention wording, and owner-only access.",
        ),
    },
    {
        "id": "feature-legal-pages",
        "title": "Terms of Service and Privacy Policy",
        "area": "Legal and privacy",
        "kind": "feature",
        "priority": None,
        "status": "implemented",
        "verification": "pending",
        "summary": (
            "Terms and Privacy pages are present in the website; verify their "
            "links and rendered content in the deployed experience."
        ),
        "evidence": "The website contains /terms and /privacy pages.",
        "acceptance_criteria": (
            "Open both pages from the website and confirm content is readable on mobile.",
        ),
    },
    {
        "id": "feature-community-safety",
        "title": "Community feedback, private reports, and scam advisories",
        "area": "Community safety",
        "kind": "feature",
        "priority": None,
        "status": "implemented",
        "verification": "partial",
        "summary": (
            "The public site accepts feedback and private scam reports, displays "
            "only consented and moderator-approved feedback, and publishes "
            "HTTPS-source-linked advisories. Confirmed subscribers receive an "
            "email when an advisory is published; there is no scheduled daily digest."
        ),
        "evidence": (
            "Community API, public pages, admin moderation tools, mobile Guide "
            "links, privacy and terms updates, and focused backend tests are present."
        ),
        "acceptance_criteria": (
            "Configure and verify production email delivery for confirmation and alert messages.",
            "Verify moderation, private evidence access, subscription, and unsubscribe in production.",
            "Define community-submission and evidence retention before launch.",
        ),
    },
    {
        "id": "completed-black-box-plan",
        "title": "Black-box test plan documentation",
        "area": "Quality documentation",
        "kind": "completed",
        "priority": None,
        "status": "complete",
        "verification": "confirmed",
        "summary": (
            "A black-box plan documents test inputs, steps, expected outcomes, "
            "safe testing guidance, and execution records."
        ),
        "evidence": "docs/BLACK_BOX_TEST_PLAN.md is in the repository.",
        "acceptance_criteria": (
            "Includes inputs, steps, and expected results for web, mobile, and extension tests.",
            "Includes safe-testing guidance and a pass/fail execution record template.",
        ),
    },
    {
        "id": "admin-project-tracker",
        "title": "Publish the full admin project-status tracker",
        "area": "Administration",
        "kind": "follow_up",
        "priority": "high",
        "status": "complete",
        "verification": "confirmed",
        "summary": (
            "The website and mobile tracker includes completed work, a feature "
            "inventory, evidence, verification state, and remaining follow-ups."
        ),
        "evidence": (
            "The tracker commit is deployed; the owner opened the live Project status "
            "page and the unauthenticated API check returned 401."
        ),
        "acceptance_criteria": (
            "Backend access tests, frontend production build, and mobile checks passed.",
            "The deployed route is available only through the admin portal.",
        ),
    },
    {
        "id": "admin-access-verification",
        "title": "Verify user and admin portal separation in production",
        "area": "Access control",
        "kind": "follow_up",
        "priority": "high",
        "status": "needs_verification",
        "verification": "partial",
        "summary": (
            "The owner confirmed admin sign-in works. A fresh normal-user denial "
            "and normal-user portal check still need to be recorded."
        ),
        "evidence": (
            "Unit tests cover the allowlist and admin API guard; this is not a recorded "
            "normal-user production test."
        ),
        "acceptance_criteria": (
            "Normal account is denied at admin UI and admin API routes.",
            "The same normal account can sign in to and use the user portal.",
        ),
    },
    {
        "id": "email-registration-delivery",
        "title": "Resolve registration confirmation email delivery",
        "area": "Authentication",
        "kind": "follow_up",
        "priority": "high",
        "status": "open",
        "verification": "pending",
        "summary": (
            "A tester reported not receiving the account-registration email. "
            "The successful admin OTP sign-in does not verify registration email delivery."
        ),
        "evidence": "No successful tester registration-email receipt has been recorded.",
        "acceptance_criteria": (
            "Reproduce with a test account and verify provider delivery.",
            "Confirm valid, expired, and reused confirmation links are handled clearly.",
        ),
    },
    {
        "id": "android-release",
        "title": "Build and distribute a current Android APK",
        "area": "Mobile release",
        "kind": "follow_up",
        "priority": "high",
        "status": "needs_verification",
        "verification": "partial",
        "summary": (
            "A current internal tester APK now builds successfully, but uses the "
            "Android debug signing key. Physical-device installation and a private "
            "production signing key are still outstanding."
        ),
        "evidence": (
            "Release build succeeded with an isolated Gradle cache. APK signing "
            "verification passed for v2; no physical Android test device was attached."
        ),
        "acceptance_criteria": (
            "Install it on a separate Android device and verify first launch and sign-in.",
            "Create a private release keystore for public distribution.",
            "Provide testers the current APK and its version or checksum.",
        ),
    },
    {
        "id": "black-box-regression",
        "title": "Execute the black-box regression plan",
        "area": "Quality",
        "kind": "follow_up",
        "priority": "high",
        "status": "open",
        "verification": "pending",
        "summary": (
            "The test plan is documented, but an end-to-end pass across the website, "
            "Android app, and browser extension has not been recorded."
        ),
        "evidence": "No completed execution record is present in the test plan.",
        "acceptance_criteria": (
            "Run every applicable case in docs/BLACK_BOX_TEST_PLAN.md.",
            "Record pass, fail, blocked, or not-applicable results with redacted evidence.",
            "Retest fixes without real payments or unauthorized targets.",
        ),
    },
    {
        "id": "neo4j-health",
        "title": "Resolve or confirm the production graph service status",
        "area": "Operations",
        "kind": "follow_up",
        "priority": "medium",
        "status": "open",
        "verification": "pending",
        "summary": (
            "The last production health check reported Neo4j as unavailable. "
            "Confirm whether graph features are expected to be active."
        ),
        "evidence": "The last recorded health check showed Neo4j unavailable.",
        "acceptance_criteria": (
            "If graph features are required, restore connectivity and verify graph routes.",
            "If optional, document expected degraded behavior and confirm clear user messaging.",
        ),
    },
    {
        "id": "extension-release",
        "title": "Validate and distribute the browser extension",
        "area": "Browser extension",
        "kind": "follow_up",
        "priority": "medium",
        "status": "open",
        "verification": "pending",
        "summary": (
            "Verify the tester package against the deployed API and confirm the "
            "installation steps work on a separate system."
        ),
        "evidence": "No separate-system installation result is recorded.",
        "acceptance_criteria": (
            "Install the current package in supported Chrome and Edge versions.",
            "Configure the deployed API URL and verify an authorized benign link check.",
            "Provide testers the correct package and concise install instructions.",
        ),
    },
    {
        "id": "ui-review",
        "title": "Audit remaining website and app UI checklist items",
        "area": "Product experience",
        "kind": "follow_up",
        "priority": "medium",
        "status": "audit",
        "verification": "pending",
        "summary": (
            "Review the original visual and content checklist against the current "
            "website and app. Confirm what is already complete before changing anything."
        ),
        "evidence": "No complete checklist-by-checklist visual audit has been recorded.",
        "acceptance_criteria": (
            "Check loading/error states, product demos, and legal-page links.",
            "Review visual patterns and copy against the original checklist.",
            "Fix only confirmed gaps and verify the affected screens.",
        ),
    },
    {
        "id": "architecture-review",
        "title": "Review remaining codebase organization work",
        "area": "Maintenance",
        "kind": "follow_up",
        "priority": "low",
        "status": "audit",
        "verification": "pending",
        "summary": (
            "Inventory remaining separation, reuse, naming, configuration, and API "
            "structure gaps before proposing additional refactoring."
        ),
        "evidence": "No current line-by-line architecture audit is recorded.",
        "acceptance_criteria": (
            "Identify concrete, reproducible cleanup opportunities.",
            "Remove code only when duplication or dead-code status is verified.",
            "Keep environment-specific values out of source code and preserve behavior.",
        ),
    },
)

# UPI Shield Black-Box Test Plan

## 1. Purpose and scope

This plan describes how to test UPI Shield through its visible user
interfaces and documented service responses, without inspecting or changing
the application source code. It covers:

- The web dashboard and account flows
- Website, screenshot, and Android APK checks
- Saved detections, reports, provider references, graph, and administration
- The Android mobile app
- The browser extension
- Usability, compatibility, accessibility, privacy, and error handling

The primary objective is to confirm that the product behaves as described,
handles invalid input and service failures clearly, and does not overstate what
its risk scores or reference matches prove.

## 2. Black-box method

Treat the application as a system with inputs and observable outputs:

1. Prepare a test account, a known test input, and the expected result.
2. Use only the normal browser, phone, or extension UI, or documented API
   requests where an API-level check is specifically listed.
3. Record the visible response, status, and any resulting saved record.
4. Compare the observed result with the expected result in this plan.
5. Mark the case **Pass**, **Fail**, **Blocked**, or **Not applicable** and
   attach a redacted screenshot or response as evidence.

Use equivalence classes (valid, invalid, unknown), boundary values (empty,
typical, maximum allowed), and state transitions (signed out/signed in,
unverified/verified, first check/repeated check). Repeat a failure once to
confirm it is reproducible before filing it.

## 3. Test environment and safety

### Recommended environment

- Use staging or a dedicated test deployment, not production, for negative,
  invalid, or repeated-upload tests.
- Use current supported Chrome or Edge for the web dashboard and extension.
- Use a supported Android phone or emulator for mobile checks.
- Use one ordinary analyst test account and one administrator test account.
- Use test email addresses and a mail sandbox where available.
- Use benign pages and URLs that you own or have explicit permission to test.
- Use harmless screenshot files, test APKs, and QR codes created for testing.

### Safety and privacy rules

- Do not initiate real UPI payments. A QR scan test must stop at displaying the
  assessment; never approve a payment.
- Do not enter real bank credentials, card numbers, PINs, OTPs, or personal
  identity documents.
- Do not upload personal screenshots or APKs containing private information.
- Do not crawl or probe websites outside the configured authorized allowlist.
- Do not use malware, exploit payloads, or destructive load tests.
- Redact session cookies, bearer tokens, API keys, email links, and personal
  data from test evidence.

## 4. Test accounts and sample data

Prepare these inputs before testing:

| Input | Purpose |
|---|---|
| Active analyst account | Normal dashboard, mobile, and saved-record tests |
| Unverified analyst account | Email verification and restricted-access tests |
| Administrator account | Admin-only page and tool tests |
| Wrong-password and unregistered test identities | Authentication error tests |
| Authorized benign HTTPS test URL | Normal website check and extension tests |
| Authorized unavailable test URL | Timeout and service-error handling |
| Valid harmless screenshot | Screenshot analysis flow |
| Invalid text file and damaged image | Upload validation and error handling |
| APK matching a configured reference | Positive reference-match test, once deployed |
| Valid APK with unknown package or signer | Unknown-reference test |
| Invalid or altered APK fixture | Archive/signature failure handling |
| QR code containing an authorized URL | Web-link QR check |
| QR code containing a dummy UPI payee | Payee-indicator lookup only; no payment |
| Non-QR image | QR error handling |

Use only files whose origin and test purpose are known. A test APK used for a
reference match should come from the trusted test reference source.

## 5. Web dashboard test cases

### 5.1 Account, authentication, and session

| ID | Test | Steps | Expected result |
|---|---|---|---|
| WEB-01 | Sign-in page availability | Open the sign-in page in a private browser window. | Page loads over HTTPS; the form and navigation are usable; no blank or broken page appears. |
| WEB-02 | Valid sign-in | Sign in with an active analyst test account. | Dashboard opens and shows the signed-in user's data. |
| WEB-03 | Incorrect password | Use a known test email with an incorrect password. | Sign-in is rejected, no session is created, and the error does not expose credentials or internal details. |
| WEB-04 | Unknown email | Attempt sign-in with an unregistered test address. | Sign-in is rejected with a safe, understandable message; account existence is not unnecessarily disclosed. |
| WEB-05 | Required and malformed fields | Submit empty fields and an invalid email format. | Invalid form is not submitted; the problem is identified near the relevant field. |
| WEB-06 | Email verification | Register a test account, open its confirmation email, and follow the verification link. Also try an expired or reused link if available. | A valid link verifies the account; expired, malformed, or reused links are rejected with a clear message. |
| WEB-07 | Password reset | Request a reset, complete it with the test email link or code, then sign in with the new and old passwords. | Reset succeeds once; new password works; old password does not; invalid or reused reset links/codes are rejected. |
| WEB-08 | Email sign-in code | Sign in using both the registered email and mobile number; test a valid, incorrect, expired, and reused email code. | In both cases the code arrives at the registered email. A valid code signs in once; incorrect, expired, malformed, and reused codes are rejected. |
| WEB-09 | Logout | Sign in, choose logout, then revisit a protected dashboard page. | Session is revoked and protected content requires sign-in again. |
| WEB-10 | Session expiry | Leave a test session idle until its configured expiry, then use a protected action. | The user is asked to sign in again; the action does not succeed as an expired session. |
| WEB-11 | Role boundary | Sign in as an analyst and open an admin-only page or action. | Access is denied and admin-only data is not displayed. |

### 5.2 Website, screenshot, and APK checks

| ID | Test | Steps | Expected result |
|---|---|---|---|
| WEB-12 | Normal website check | Submit an authorized, reachable HTTPS test URL. | A saved result is shown with a risk score and available explanatory signals. The score is described as a risk assessment, not a probability or proof of authenticity. |
| WEB-13 | Malformed URL | Submit empty input, malformed URL text, or an unsupported scheme. | Input is rejected clearly; no successful or safe-looking result is produced. |
| WEB-14 | Unavailable website | Submit an authorized test URL deliberately made unavailable. | A clear timeout/unavailable result is shown; the failed fetch is not reported as a successful safety check. |
| WEB-15 | URL outside authorized allowlist | Submit a URL outside the configured test crawl allowlist. | The operation is rejected or constrained by configuration; an unauthorized destination is not crawled. |
| WEB-16 | Valid screenshot | Upload a harmless screenshot from a test page. | Analysis completes or explicitly reports a limitation such as unavailable OCR. The result does not claim that the image proves which live site produced it. |
| WEB-17 | Wrong screenshot file type | Upload a text file or unsupported file as a screenshot. | Upload is rejected with a clear error; no detection is falsely reported as completed. |
| WEB-18 | Damaged or oversized screenshot | Upload a corrupted image or a safe fixture above the configured limit. | The file is rejected or a clear processing error appears; service remains usable afterward. |
| WEB-19 | Valid APK structure | Upload a test APK with a valid Android package structure. | Structural metadata is shown separately from signature, publisher, and authenticity status. |
| WEB-20 | Invalid APK archive | Rename a text file to `.apk` and upload it. | File is rejected as an invalid APK; it is not described as genuine or verified. |
| WEB-21 | Trusted APK reference match | After the Android verifier is deployed, upload the trusted reference APK. | Signature verification succeeds and the package/signer reference match is displayed. The result must not claim malware-free behavior or guaranteed safety. |
| WEB-22 | Unknown APK signer | Upload a valid APK whose package or signer is not in the curated registry. | Result remains unknown/no-match, even if its signature is cryptographically valid. Unknown is not reported as fake. |
| WEB-23 | Invalid APK signature | In staging, upload a safe test fixture with an invalid signature. | Signature status indicates failure; publisher remains unverified and the app is not automatically labeled malicious. |
| WEB-24 | Verifier unavailable | In a dedicated staging build without Android SDK tools, inspect a valid APK. | Status says signature verification was not performed; no reference match is claimed. |

**Deployment note:** WEB-21 through WEB-24 require the Android Build-Tools and
Java verifier to be present in the deployed API image. Until that deployment is
confirmed, the production expectation is “not performed” or “unknown,” not a
reference match.

### 5.3 Saved results, references, reports, and admin

| ID | Test | Steps | Expected result |
|---|---|---|---|
| WEB-25 | Save and refresh a detection | Complete a check, note its result, refresh the detections page. | The check appears once with consistent details; refresh does not create duplicates. |
| WEB-26 | Detection detail | Open a saved result. | Details correspond to the selected check; risk-score and authenticity limitations are visible where applicable. |
| WEB-27 | User data separation | Create a saved result as analyst A, then sign in as analyst B and inspect the list and detail page. | Analyst B cannot see or retrieve analyst A's private records. |
| WEB-28 | Full PDF report | Download and open the full report. | PDF opens, contains the expected sections and data, and belongs only to the requesting user or authorized admin. |
| WEB-29 | Section PDF report | Download each available section report. | Correct section is present; download is a valid, non-empty PDF. |
| WEB-30 | Report error handling | Try to download while signed out or during a staging service outage. | Clear sign-in or service error appears; no success message is shown for a failed download. |
| WEB-31 | Provider references | Browse the provider directory and open a source-backed entry. | Provider name, source, and review information are shown where available. Caveat distinguishes a brand association from payment safety. |
| WEB-32 | Unknown provider reference | Search for a provider/domain that is not listed. | No match is described as unknown/not listed, not proof the provider is fake. |
| WEB-33 | Website connection graph | Open the connections view with saved data, then test the empty-state account if available. | Existing relationships are displayed consistently; empty data produces a useful empty state rather than invented connections. |
| WEB-34 | Admin overview and activity | As admin, open the overview and activity pages. | Admin-only information loads and contains the expected records and counts. |
| WEB-35 | Analyst blocked from admin | Repeat WEB-34 as a normal analyst. | Access is denied; admin data is not disclosed. |
| WEB-36 | Health endpoint | Open the documented health endpoint. | A valid health response is returned without exposing credentials or secrets. |
| WEB-37 | Admin project-status tracker | As admin, open `/admin/work-items` from the Admin tools page and inspect completed work, feature inventory, and follow-ups. | All three sections show status, verification basis, and details; implemented features are not presented as production-verified without evidence. |
| WEB-38 | Work-list access boundary | Open the work-list page and call its API as a normal analyst and while signed out. | The page does not disclose the list; the API rejects normal analysts and unauthenticated requests. |
| WEB-39 | Public getting-started guide | Open `/getting-started` while signed out, then open it from the signed-in user navigation. | Feature purposes and steps are readable in both states; guidance does not imply a risk score guarantees safety. |
| WEB-40 | Android demo download | Open `/download-app` from the sign-in page and signed-in user navigation, then download the linked APK. | Download resolves to the published college-demo asset; page explains debug signing, network needs, and installation limits. |

## 6. Mobile app test cases

| ID | Test | Steps | Expected result |
|---|---|---|---|
| MOB-01 | Valid configuration and startup | Start a test build with valid API and web URLs configured. | App opens and connects to the configured test service. |
| MOB-02 | Missing or invalid configuration | In a test build, omit or invalidate an endpoint. | App shows a configuration error; it does not silently select an unintended production endpoint. |
| MOB-03 | Sign-in and logout | Sign in with a test account, then log out. | Dashboard is available only while signed in; after logout, protected screens require authentication. |
| MOB-04 | Session persistence | Close and reopen the app while signed in, then repeat after logout. | Session behavior follows the product policy; logout does not restore the previous session. |
| MOB-05 | Mobile dashboard and saved checks | Open the dashboard and saved website checks. | Counts and check details correspond to the signed-in test user. |
| MOB-06 | Pasted or shared link | Paste or share an authorized test URL into the app. | URL check completes or reports a clear connection error; unknown is not called safe. |
| MOB-07 | QR with website URL | Scan a test QR containing an authorized URL. | App assesses the embedded URL and displays the result; it does not unexpectedly navigate or initiate payment. |
| MOB-08 | QR with dummy UPI payee | Scan a QR with a dummy payee address. | App reports indicator lookup results and explains that an unmatched payee is not verified safe; no payment is started. |
| MOB-09 | Invalid QR and camera denial | Scan a non-QR image and separately deny camera permission. | Invalid QR produces a clear error; denied permission is explained and the app remains usable. |
| MOB-10 | One-time check persistence | Perform a one-time mobile link or QR check, then inspect saved dashboard records. | One-time result is shown on the phone as designed and is not unexpectedly added to the saved detection queue. |
| MOB-11 | Registration navigation | Tap “Create an account.” | The intended dashboard registration page opens in the browser. |
| MOB-12 | Admin-only mobile tools | Open admin functions as an admin, then as an analyst. | Admin can use authorized tools; regular analyst cannot access them. |
| MOB-13 | Network interruption | Disable network during a check and retry after restoring it. | App reports the failure without a false success and offers a working retry. |
| MOB-14 | Screen size and orientation | Test supported phone sizes and portrait/landscape orientation. | Important text and controls remain visible, readable, and operable. |
| MOB-15 | Admin project-status tracker | Open Admin tools as the admin and review the completed, feature, and follow-up groups; repeat as a normal analyst. | Admin sees status, verification basis, evidence, and next steps; normal analyst has no admin entry point or tracker access. |
| MOB-16 | Install without a computer connection | Transfer the trusted APK to a separate Android phone, verify its published SHA-256, and install it from the phone's file manager. | APK installs on a supported device without USB debugging or a computer; package is UPI Shield and install finishes without an error. |
| MOB-17 | Offline launch and service-dependent features | After installation, disable Wi-Fi/mobile data, open the app, and attempt sign-in or a QR/link assessment; restore connectivity and retry. | App does not claim an assessment succeeded offline; it presents a clear connection error and works after connectivity is restored. |
| MOB-18 | In-app feature guide | Open Guide from the sign-in screen and signed-in app navigation; follow its web guide link. | Guidance explains features and safety limits before and after sign-in; the web guide opens successfully. |

## 7. Browser extension test cases

| ID | Test | Steps | Expected result |
|---|---|---|---|
| EXT-01 | Configure the extension | Set the trusted test API address and save it. | Configuration is saved and remains after reopening the popup. |
| EXT-02 | Authenticated click-time check | Sign into the dashboard connected to the same test API; click an external test link. | Extension shows the result before opening the link. |
| EXT-03 | Risk warning | Click an authorized test link that generates warning signals. | Warning explains the signals and offers the intended continue/back choices. |
| EXT-04 | Unknown link | Click a URL with no known match. | Result is labeled unknown or low-signal, not verified safe. |
| EXT-05 | Signed-out or unavailable API | Sign out or make the staging API unavailable, then click a link. | Extension shows a sign-in or connection error instead of silently reporting success. |
| EXT-06 | Scope limitation | Type a URL directly in the address bar or open it from another application. | Confirm and document that the click-time extension does not claim to check those paths. |

## 8. Cross-cutting checks

Perform these checks for each relevant interface:

| Area | How to test | Expected result |
|---|---|---|
| Input boundaries | Try empty, ordinary, long-but-valid, malformed, and unsupported input. | Valid input is handled; invalid input receives a specific, safe error. |
| Loading and empty states | Test accounts with and without saved data; throttle network in browser tools where available. | Loading indicators appear; empty states explain the next action; the page does not freeze. |
| Service failures | In staging, simulate offline client, unavailable API, and email delivery failure. | Error is visible and retryable where appropriate; no false success is shown. |
| Browser compatibility | Test supported current Chrome, Edge, and Firefox versions. | Core controls, forms, and results remain usable. |
| Responsive layout | Test narrow/mobile viewport and 200% zoom. | Content remains readable; no critical control is clipped or unreachable. |
| Keyboard access | Navigate with Tab, Shift+Tab, Enter, and Escape. | Focus is visible and interactive controls can be reached and activated. |
| Privacy | Inspect pages and downloads as two separate test users. | Private records, screenshots, and reports are not exposed across accounts. |
| Trust wording | Review check results, reports, and error messages. | Risk score is not called a probability; unknown is not equated with fake or safe; reference match is not described as a malware scan. |

## 9. Execution record

Copy this block for each test run:

```text
Test run:
Date and time:
Environment/build:
Browser/device and version:
Test account role:
Test case ID:
Preconditions:
Steps performed:
Expected result:
Actual result:
Status (Pass / Fail / Blocked / Not applicable):
Evidence location (redacted):
Issue/reference:
```

### Status definitions

- **Pass:** Observed output matches the expected result.
- **Fail:** A repeatable difference exists between actual and expected behavior.
- **Blocked:** The test could not run because a prerequisite or service was
  unavailable.
- **Not applicable:** The feature is not enabled for that build or account.

### Completion criteria

- All applicable authentication, access-control, and data-separation cases pass.
- No test failure reports a successful or safe result after an operation failed.
- Risk scores, unknown results, and APK reference matches retain their stated
  limitations in the UI.
- Every failure has reproducible steps and redacted evidence.
- Deployment-dependent APK reference tests are marked **Blocked** until the
  verifier-enabled API deployment is confirmed.

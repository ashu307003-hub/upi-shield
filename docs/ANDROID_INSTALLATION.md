# Android app installation and connectivity

## Can it be installed without connecting the phone to a computer?

Yes. The APK is a standalone Android package. Once the file has been transferred
to or downloaded on the phone, install it from the phone's Downloads or file
manager. A computer connection is not required for installation or later use.

The version 1.1.4 APK (version code 6) is built for `com.upishield.mobile`,
supports Android 7.0 (API 24) and newer, and includes `arm64-v8a` and
`armeabi-v7a` native libraries. It is 43,113,138 bytes (about 43 MB).

Use v1.1.4. It includes the public UPI safety Updates tab. The v1.1.1 APK was
accidentally packaged without the JavaScript bundle, causing the red "Unable to
load script" screen. Version 1.1.2 included
the bundle but its screenshot uploads failed because its multipart file part
format was unsupported. Version 1.1.3 uses Expo's file-backed Blob format.
The release APK includes `assets/index.android.bundle` and does not require
Metro.

To build the standalone release APK, run `npm run build:android:release` from
`mobile/` and use
`mobile/android/app/build/outputs/apk/release/app-release.apk`. Do not upload
the APK from `outputs/apk/debug/`.

## Tester install steps

1. Transfer the APK through a trusted channel, or download it directly to the
   Android phone.
2. Verify the SHA-256 digest before installing:

   ```text
   7900B9CD3281602010B0A077D6B93A709DB183FE9CFCCF80B1A30905BE2AA52D
   ```

3. Open the APK from Downloads or the file manager. If Android asks, allow
   that specific app (for example, the browser or file manager) to install
   unknown apps. Only do this for an APK obtained from a trusted source and
   whose digest matches.
4. Confirm the app is named **UPI Shield** and install it.
5. Connect to Wi-Fi or mobile data, open the app, and sign in. Email-code
   sign-in requires access to the registered email inbox.

## Build-signing limitation

This tester APK is a **debug-signed release build**, not a production release.
Its signature was verified with Android's APK Signature Scheme v2 and uses the
standard Android debug certificate. Do not publish it in an app store or treat
that certificate as proof of the publisher's identity. A production release
needs a private release keystore that is securely backed up and used for every
future update. An APK signed with a different key generally cannot update an
existing installation in place.

## Internet and offline behavior

Installation itself is offline once the APK is on the phone. Normal app
operation is not offline-capable:

- The app requires its configured UPI Shield API origin at build time.
- Sign-in, registration, password reset, dashboard/history, website checks,
  QR/payee checks, saved captures, and admin data make server
  requests and require network access.
- The app does not bundle an offline threat database or queue checks for later.
  A QR can be scanned locally, but its risk assessment requires the API.
- Without a network connection, the app may open, but authentication restoration
  and data-loading actions will show connection errors; do not treat an
  uncompleted check as a clean result.

The v1.1.4 APK uses the same signing certificate as v1.1.3 and has a higher
version code, so it can update that installation without uninstalling. Its
package/version, APK Signature Scheme v2 signature, and bundled JavaScript were
verified, but this build has not yet been installed and interactively tested on
a device. Automated mobile tests pass; sign-in, screenshot upload, and payment
screenshot-review flows still need interactive verification. Complete the
relevant `MOB-01`, `MOB-02`, `MOB-03`, and `MOB-13` cases in
`./BLACK_BOX_TEST_PLAN.md` before considering those features device-verified.

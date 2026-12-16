import tempfile
import unittest
import zipfile
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import patch

from backend.crawler.app_inspector import _AndroidTools, inspect_apk

GOOGLE_PAY_MODERN_SIGNER = (
    "ce738b164e974bc40d4605a59ff7aec1bcfca8c3a9b01e2333a6c73be5802e59"
)
GOOGLE_PAY_LEGACY_SIGNER = (
    "c17b8e3e427bfcd99cc65ec24ff53ae917424292d723615b74636468e3223c0b"
)
GOOGLE_PAY_PACKAGE = "com.google.android.apps.nbu.paisa.user"

_NO_ANDROID_TOOLS = _AndroidTools(None, None, None)
_ANDROID_TOOLS = _AndroidTools(
    "java",
    Path("apksigner.jar"),
    Path("aapt.exe"),
)


class ApkInspectorTests(unittest.TestCase):
    def _write_apk(self, directory: str, signature_marker: bool) -> Path:
        apk = Path(directory) / "test.apk"
        with zipfile.ZipFile(apk, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("AndroidManifest.xml", b"manifest")
            archive.writestr("classes.dex", b"dex")
        if signature_marker:
            with apk.open("ab") as archive_file:
                archive_file.write(b"APK Sig Block 42")
        return apk

    def _inspect_without_android_tools(self, apk: Path) -> dict:
        with patch(
            "backend.crawler.app_inspector._find_android_tools",
            return_value=_NO_ANDROID_TOOLS,
        ):
            return inspect_apk(apk)

    def _run_verified_google_pay_inspection(self, apk: Path) -> dict:
        verified_output = f"""Verifies
Verified using v3 scheme (APK Signature Scheme v3): true
Verified using v3.1 scheme (APK Signature Scheme v3.1): true
V3.1 Signer: (minSdkVersion=33, maxSdkVersion=2147483647) certificate SHA-256 digest: {GOOGLE_PAY_MODERN_SIGNER}
V3.0 Signer: (minSdkVersion=24, maxSdkVersion=32) certificate SHA-256 digest: {GOOGLE_PAY_LEGACY_SIGNER}
Source Stamp Signer: certificate SHA-256 digest: {'a' * 64}
"""

        def run_command(command: list[str]) -> CompletedProcess[str]:
            if command[0] == str(_ANDROID_TOOLS.aapt):
                return CompletedProcess(
                    command,
                    0,
                    stdout=f"package: name='{GOOGLE_PAY_PACKAGE}' versionCode='3794013'\n",
                    stderr="",
                )
            return CompletedProcess(
                command,
                0,
                stdout=verified_output,
                stderr="",
            )

        with (
            patch(
                "backend.crawler.app_inspector._find_android_tools",
                return_value=_ANDROID_TOOLS,
            ),
            patch(
                "backend.crawler.app_inspector._run_android_command",
                side_effect=run_command,
            ),
        ):
            return inspect_apk(apk)

    def test_signature_marker_does_not_claim_verified_publisher(self):
        with tempfile.TemporaryDirectory() as directory:
            apk = self._write_apk(directory, signature_marker=True)
            result = self._inspect_without_android_tools(apk)

        self.assertTrue(result["signature_markers_present"])
        self.assertEqual(result["signature_verification"], "not_performed")
        self.assertEqual(result["publisher_verification"], "unknown")
        self.assertEqual(result["authenticity_status"], "unknown")

    def test_missing_signature_marker_is_unknown_not_confirmed_fake(self):
        with tempfile.TemporaryDirectory() as directory:
            apk = self._write_apk(directory, signature_marker=False)
            result = self._inspect_without_android_tools(apk)

        self.assertFalse(result["signature_markers_present"])
        self.assertEqual(result["authenticity_status"], "unknown")
        self.assertIn(
            "Permissions are not decoded from the Android manifest.",
            result["verification_limitations"],
        )

    def test_verified_google_pay_package_and_signer_match_reference(self):
        with tempfile.TemporaryDirectory() as directory:
            apk = self._write_apk(directory, signature_marker=True)
            result = self._run_verified_google_pay_inspection(apk)

        self.assertEqual(result["package_name"], GOOGLE_PAY_PACKAGE)
        self.assertEqual(result["signature_verification"], "verified")
        self.assertEqual(result["publisher_verification"], "verified")
        self.assertEqual(result["authenticity_status"], "verified_match")
        self.assertTrue(result["reference_match"])
        self.assertEqual(result["reference_app_name"], "Google Pay")
        self.assertEqual(
            result["signer_sha256_digests"],
            sorted([GOOGLE_PAY_MODERN_SIGNER, GOOGLE_PAY_LEGACY_SIGNER]),
        )

    def test_valid_but_unrecognized_signer_remains_unknown(self):
        with tempfile.TemporaryDirectory() as directory:
            apk = self._write_apk(directory, signature_marker=True)
            unknown_signer_output = (
                "Verifies\n"
                "Verified using v3 scheme (APK Signature Scheme v3): true\n"
                f"Signer certificate SHA-256 digest: {'b' * 64}\n"
            )

            def run_command(command: list[str]) -> CompletedProcess[str]:
                if command[0] == str(_ANDROID_TOOLS.aapt):
                    return CompletedProcess(
                        command,
                        0,
                        stdout=f"package: name='{GOOGLE_PAY_PACKAGE}'\n",
                        stderr="",
                    )
                return CompletedProcess(
                    command,
                    0,
                    stdout=unknown_signer_output,
                    stderr="",
                )

            with (
                patch(
                    "backend.crawler.app_inspector._find_android_tools",
                    return_value=_ANDROID_TOOLS,
                ),
                patch(
                    "backend.crawler.app_inspector._run_android_command",
                    side_effect=run_command,
                ),
            ):
                result = inspect_apk(apk)

        self.assertEqual(result["signature_verification"], "verified")
        self.assertEqual(result["publisher_verification"], "unknown")
        self.assertEqual(result["authenticity_status"], "unknown")
        self.assertFalse(result["reference_match"])

    def test_invalid_signature_is_not_reported_as_fake_or_verified(self):
        with tempfile.TemporaryDirectory() as directory:
            apk = self._write_apk(directory, signature_marker=True)

            def run_command(command: list[str]) -> CompletedProcess[str]:
                if command[0] == str(_ANDROID_TOOLS.aapt):
                    return CompletedProcess(
                        command,
                        0,
                        stdout=f"package: name='{GOOGLE_PAY_PACKAGE}'\n",
                        stderr="",
                    )
                return CompletedProcess(
                    command,
                    1,
                    stdout="",
                    stderr="DOES NOT VERIFY",
                )

            with (
                patch(
                    "backend.crawler.app_inspector._find_android_tools",
                    return_value=_ANDROID_TOOLS,
                ),
                patch(
                    "backend.crawler.app_inspector._run_android_command",
                    side_effect=run_command,
                ),
            ):
                result = inspect_apk(apk)

        self.assertEqual(result["signature_verification"], "failed")
        self.assertEqual(result["publisher_verification"], "unknown")
        self.assertEqual(result["authenticity_status"], "unknown")


if __name__ == "__main__":
    unittest.main()

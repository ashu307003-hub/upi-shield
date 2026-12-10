from pathlib import Path
import tempfile
import unittest

from scripts.google_drive_oauth_setup import write_credentials_file


class GoogleDriveOAuthSetupTests(unittest.TestCase):
    def test_credentials_file_contains_drive_settings_and_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as directory:
            output_path = Path(directory) / "drive.env"
            write_credentials_file(
                output_path,
                "client-id",
                "client-secret",
                "refresh-token",
                "folder-id",
            )
            content = output_path.read_text(encoding="utf-8")

            self.assertIn("SCREENSHOT_STORAGE=google_drive", content)
            self.assertIn("GOOGLE_DRIVE_REFRESH_TOKEN=refresh-token", content)
            self.assertIn("GOOGLE_DRIVE_FOLDER_ID=folder-id", content)
            with self.assertRaises(FileExistsError):
                write_credentials_file(
                    output_path,
                    "other-client-id",
                    "other-client-secret",
                    "other-refresh-token",
                    "other-folder-id",
                )


if __name__ == "__main__":
    unittest.main()

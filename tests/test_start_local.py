from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import tempfile
import unittest
from urllib.parse import unquote, urlsplit
from unittest.mock import patch

from backend.config import Settings
from scripts import start_local


class LocalEnvironmentTests(unittest.TestCase):
    def test_new_env_gets_distinct_strong_secrets_without_printing_them(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            env_file = root / ".env"
            example_file = root / ".env.example"
            example_file.write_text(
                Path(start_local.ROOT, ".env.example").read_text(encoding="utf-8"),
                encoding="utf-8",
            )

            with patch.object(start_local, "ENV_FILE", env_file), patch.object(
                start_local, "ENV_EXAMPLE", example_file
            ):
                output = StringIO()
                with redirect_stdout(output):
                    self.assertTrue(start_local.ensure_env())

                values = start_local.parse_env_file(env_file)
                generated_secrets = [values[key] for key in start_local.SECRET_KEYS]
                self.assertEqual(len(set(generated_secrets)), len(generated_secrets))
                self.assertTrue(
                    all(start_local._is_strong_secret(value) for value in generated_secrets)
                )
                self.assertEqual(
                    unquote(urlsplit(values["DATABASE_URL"]).password or ""),
                    values["POSTGRES_PASSWORD"],
                )
                self.assertEqual(
                    unquote(urlsplit(values["REDIS_URL"]).password or ""),
                    values["REDIS_PASSWORD"],
                )
                for key in start_local.SECRET_KEYS:
                    self.assertNotIn(values[key], output.getvalue())

    def test_existing_weak_env_is_not_modified_or_echoed(self):
        weak_value = "change-me"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            env_file = root / ".env"
            example_file = root / ".env.example"
            example_file.write_text("", encoding="utf-8")
            env_file.write_text(
                "\n".join(
                    (
                        f"DATABASE_URL=postgresql://user:{weak_value}@localhost/db",
                        f"POSTGRES_PASSWORD={weak_value}",
                        f"NEO4J_PASSWORD={weak_value}",
                        f"REDIS_PASSWORD={weak_value}",
                        f"REDIS_URL=redis://:{weak_value}@localhost:6379/0",
                        f"ADMIN_API_KEY={weak_value}",
                        f"MFA_ENCRYPTION_KEY={weak_value}",
                    )
                ),
                encoding="utf-8",
            )
            before = env_file.read_text(encoding="utf-8")

            with patch.object(start_local, "ENV_FILE", env_file), patch.object(
                start_local, "ENV_EXAMPLE", example_file
            ):
                output = StringIO()
                with redirect_stdout(output):
                    self.assertFalse(start_local.ensure_env())

                self.assertEqual(env_file.read_text(encoding="utf-8"), before)
                self.assertNotIn(weak_value, output.getvalue())
                self.assertIn("POSTGRES_PASSWORD", output.getvalue())

    def test_compose_requires_secrets_and_uses_loopback_with_redis_auth(self):
        compose = Path(start_local.ROOT, "docker-compose.yml").read_text(encoding="utf-8")
        self.assertIn("${POSTGRES_PASSWORD:?", compose)
        self.assertIn("${NEO4J_PASSWORD:?", compose)
        self.assertIn("${REDIS_PASSWORD:?", compose)
        self.assertIn("--requirepass", compose)
        for port in ("5432", "7474", "7687", "6379", "2525", "8025"):
            self.assertIn(f"127.0.0.1:{port}:", compose)

    def test_config_has_empty_missing_secret_defaults_including_mfa_key(self):
        settings = Settings(_env_file=None, database_url="postgresql://user:pass@localhost/db")
        self.assertEqual(settings.neo4j_password, "")
        self.assertEqual(settings.redis_url, "")
        self.assertEqual(settings.mfa_encryption_key, "")
        self.assertNotIn("mfa_encryption_key", repr(settings))


if __name__ == "__main__":
    unittest.main()

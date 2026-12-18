import csv
import unittest
from pathlib import Path

from backend.config import Settings


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]


class RenderPostgresConfigTests(unittest.TestCase):
    def test_render_postgres_urls_use_asyncpg_driver(self):
        for prefix in ("postgres://", "postgresql://"):
            with self.subTest(prefix=prefix):
                settings = Settings(
                    _env_file=None,
                    database_url=f"{prefix}user:pass@db.example:5432/upi_shield",
                )
                self.assertEqual(
                    settings.database_url,
                    "postgresql+asyncpg://user:pass@db.example:5432/upi_shield",
                )

    def test_asyncpg_url_is_not_rewritten(self):
        url = "postgresql+asyncpg://user:pass@db.example:5432/upi_shield"
        self.assertEqual(
            Settings(_env_file=None, database_url=url).database_url,
            url,
        )

    def test_render_image_includes_evaluation_dataset_and_fixtures(self):
        dockerfile = (REPOSITORY_ROOT / "Dockerfile").read_text(encoding="utf-8")
        dockerignore = (REPOSITORY_ROOT / ".dockerignore").read_text(
            encoding="utf-8"
        )
        self.assertIn("COPY data/labels.csv ./data/labels.csv", dockerfile)
        self.assertIn("COPY data/evaluation/ ./data/evaluation/", dockerfile)
        self.assertNotIn("data/labels.csv", dockerignore)
        self.assertNotIn("data/evaluation/", dockerignore)

        with (REPOSITORY_ROOT / "data/labels.csv").open(
            newline="",
            encoding="utf-8",
        ) as dataset:
            rows = list(csv.DictReader(dataset))

        self.assertTrue(rows)
        for row in rows:
            for field in ("screenshot", "dom"):
                with self.subTest(field=field, path=row[field]):
                    self.assertTrue((REPOSITORY_ROOT / row[field]).is_file())

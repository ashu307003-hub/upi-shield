from contextlib import nullcontext
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import Mock, patch

import numpy as np
from PIL import Image

from backend.detection import visual
from backend.detection.behavioral import BehavioralSignals
from backend.detection.scorer import score


class VisualFeatureFallbackTests(unittest.TestCase):
    def _write_image(self, path: Path) -> None:
        Image.new("RGB", (8, 8), color="white").save(path)

    def test_ocr_failure_is_distinguished_from_successful_empty_text(self):
        with TemporaryDirectory() as directory:
            image_path = Path(directory) / "screenshot.png"
            self._write_image(image_path)

            failing_ocr = SimpleNamespace(
                image_to_string=Mock(side_effect=RuntimeError("OCR failed"))
            )
            with patch.dict(sys.modules, {"pytesseract": failing_ocr}):
                with self.assertLogs("backend.detection.visual", level="ERROR"):
                    text, warning = visual._ocr_text(image_path)

            self.assertEqual(text, "")
            self.assertEqual(
                warning,
                "OCR could not run; OCR evidence was omitted.",
            )

            empty_ocr = SimpleNamespace(image_to_string=Mock(return_value=""))
            with patch.dict(sys.modules, {"pytesseract": empty_ocr}):
                text, warning = visual._ocr_text(image_path)

            self.assertEqual(text, "")
            self.assertIsNone(warning)

    def test_unavailable_embedding_returns_an_explicit_warning(self):
        with patch.object(visual, "_embedding_model", return_value=None):
            embedding, warning = visual._image_embedding("unused.png")

        self.assertIsNone(embedding)
        self.assertEqual(
            warning,
            "Deep image embedding model is unavailable; embedding evidence was omitted.",
        )

    def test_missing_optional_embedding_dependency_is_not_logged_as_an_error(self):
        visual._embedding_model.cache_clear()
        try:
            with (
                patch.dict(sys.modules, {"timm": None}),
                self.assertLogs("backend.detection.visual", level="INFO") as logs,
            ):
                model = visual._embedding_model()
        finally:
            visual._embedding_model.cache_clear()

        self.assertIsNone(model)
        self.assertTrue(
            any("optional dependencies" in message for message in logs.output)
        )
        self.assertFalse(any("Traceback" in message for message in logs.output))

    def test_available_embedding_returns_a_vector_without_warning(self):
        class FakeTensor:
            def unsqueeze(self, _dimension):
                return self

        class FakeOutput:
            def detach(self):
                return self

            def cpu(self):
                return self

            def numpy(self):
                return np.array([3.0, 4.0])

        class FakeModel:
            def __call__(self, _tensor):
                return FakeOutput()

        class FakeTorch:
            @staticmethod
            def no_grad():
                return nullcontext()

        with (
            TemporaryDirectory() as directory,
            patch.object(
                visual,
                "_embedding_model",
                return_value=(FakeModel(), lambda _image: FakeTensor(), FakeTorch),
            ),
        ):
            image_path = Path(directory) / "screenshot.png"
            self._write_image(image_path)
            embedding, warning = visual._image_embedding(image_path)

        np.testing.assert_allclose(embedding, np.array([0.6, 0.8]))
        self.assertIsNone(warning)

    def test_phash_result_carries_feature_warnings(self):
        with TemporaryDirectory() as directory:
            image_path = Path(directory) / "screenshot.png"
            self._write_image(image_path)
            with (
                patch.object(
                    visual,
                    "_ocr_text",
                    return_value=("", "OCR could not run; OCR evidence was omitted."),
                ),
                patch.object(
                    visual,
                    "_layout_signature",
                    return_value=np.ones(4),
                ),
                patch.object(
                    visual,
                    "_image_embedding",
                    return_value=(
                        None,
                        "Deep image embedding model is unavailable; "
                        "embedding evidence was omitted.",
                    ),
                ),
                patch.object(
                    visual,
                    "_brand_reference_features",
                    return_value=(
                        {},
                        ["No visual brand reference images are configured."],
                    ),
                ),
            ):
                result = visual.phash_match(image_path)

        self.assertEqual(
            result["analysis_warnings"],
            [
                "OCR could not run; OCR evidence was omitted.",
                "Deep image embedding model is unavailable; "
                "embedding evidence was omitted.",
                "No visual brand reference images are configured.",
            ],
        )

    def test_reference_feature_failure_is_reported(self):
        visual._brand_reference_features.cache_clear()
        self.addCleanup(visual._brand_reference_features.cache_clear)

        with TemporaryDirectory() as directory:
            brand_directory = Path(directory) / "example"
            brand_directory.mkdir()
            self._write_image(brand_directory / "reference.png")

            with (
                patch.object(visual, "BRANDS_DIR", Path(directory)),
                patch.object(
                    visual,
                    "_layout_signature",
                    side_effect=RuntimeError("feature extraction failed"),
                ),
                self.assertLogs("backend.detection.visual", level="ERROR"),
            ):
                references, warnings = visual._brand_reference_features()

        self.assertEqual(references, {})
        self.assertIn(
            "Some brand reference images could not be processed.",
            warnings,
        )

    def test_visual_warnings_are_included_in_detection_reasons(self):
        warning = "OCR could not run; OCR evidence was omitted."
        with TemporaryDirectory() as directory:
            dom_path = Path(directory) / "page.html"
            dom_path.write_text("<html></html>", encoding="utf-8")
            with (
                patch(
                    "backend.detection.scorer.official_brand_for_url",
                    return_value=None,
                ),
                patch(
                    "backend.detection.scorer.phash_match",
                    return_value={
                        "visual_similarity": 0.1,
                        "analysis_warnings": [warning],
                    },
                ),
                patch(
                    "backend.detection.scorer.inspect_dom",
                    return_value=BehavioralSignals(),
                ),
                patch(
                    "backend.detection.scorer.domain_risk",
                    return_value=(0.0, []),
                ),
            ):
                result = score(
                    "https://example.test",
                    "unused.png",
                    str(dom_path),
                    domain_intel={"threat_intel": {"matched": False}},
                )

        self.assertIn(
            f"Visual analysis incomplete: {warning}",
            result["reasons"],
        )


if __name__ == "__main__":
    unittest.main()

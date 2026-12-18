import io
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from httpx import ASGITransport, AsyncClient
from PIL import Image

from backend.main import app, get_current_user, require_api_key
from backend.payment_screenshot import review_payment_screenshot_text


class PaymentScreenshotReviewTests(unittest.IsolatedAsyncioTestCase):
    def test_extracts_only_masked_payment_details_and_does_not_claim_verification(self):
        review = review_payment_screenshot_text(
            "Payment successful. Amount ₹1,250.00 paid to "
            "person.name@okaxis. UPI Ref No 123456789012"
        )

        self.assertEqual(review.assessment, "payment_text_detected")
        self.assertEqual(review.visible_status, "success_claimed")
        self.assertEqual(review.amount, "₹1250.00")
        self.assertEqual(review.masked_upi_id, "p***@okaxis")
        self.assertEqual(review.reference_last_four, "9012")
        self.assertIn("not checked against a bank", " ".join(review.signals))
        self.assertNotIn("123456789012", review.model_dump_json())
        self.assertIn("cannot prove", review.notice)

    def test_pending_failed_or_demo_text_is_reported_as_warning_not_fake(self):
        review = review_payment_screenshot_text(
            "UPI payment pending. This is a demo transaction."
        )

        self.assertEqual(review.assessment, "warning_signs_detected")
        self.assertEqual(review.visible_status, "pending_or_failed")
        self.assertNotIn("fake", " ".join(review.signals).lower())

    def test_non_receipt_and_unreadable_inputs_are_not_called_safe(self):
        unreadable = review_payment_screenshot_text(" ")
        non_receipt = review_payment_screenshot_text("Welcome to the account page")

        self.assertEqual(unreadable.assessment, "not_enough_text")
        self.assertEqual(non_receipt.assessment, "not_payment_receipt")

    def test_ocr_failure_is_explicit(self):
        review = review_payment_screenshot_text(
            "",
            "OCR could not run; OCR evidence was omitted.",
        )

        self.assertEqual(review.assessment, "analysis_unavailable")
        self.assertTrue(review.signals)

    def test_web_and_mobile_routes_require_only_a_screenshot(self):
        schema = app.openapi()
        for path in (
            "/payment-screenshot/check",
            "/mobile/payment-screenshot/check",
        ):
            operation = schema["paths"][path]["post"]
            request_schema = operation["requestBody"]["content"][
                "multipart/form-data"
            ]["schema"]
            schema_name = request_schema["$ref"].rsplit("/", 1)[-1]
            body_schema = schema["components"]["schemas"][schema_name]
            self.assertEqual(body_schema["required"], ["screenshot"])

    async def test_web_and_mobile_endpoints_review_uploaded_images(self):
        buffer = io.BytesIO()
        Image.new("RGB", (4, 4), color="white").save(buffer, format="PNG")
        image_bytes = buffer.getvalue()
        original_overrides = app.dependency_overrides.copy()
        app.dependency_overrides[require_api_key] = lambda: None
        app.dependency_overrides[get_current_user] = lambda: SimpleNamespace(id=1)

        try:
            with patch(
                "backend.main.ocr_text_from_bytes",
                return_value=("UPI payment successful ₹200", None),
            ):
                async with AsyncClient(
                    transport=ASGITransport(app=app),
                    base_url="http://testserver",
                ) as client:
                    web_response = await client.post(
                        "/payment-screenshot/check",
                        files={
                            "screenshot": (
                                "payment.png",
                                image_bytes,
                                "image/png",
                            )
                        },
                    )
                    mobile_response = await client.post(
                        "/mobile/payment-screenshot/check",
                        files={
                            "screenshot": (
                                "payment.png",
                                image_bytes,
                                "image/png",
                            )
                        },
                    )
        finally:
            app.dependency_overrides.clear()
            app.dependency_overrides.update(original_overrides)

        for response in (web_response, mobile_response):
            self.assertEqual(response.status_code, 200)
            self.assertEqual(
                response.json()["visible_status"],
                "success_claimed",
            )
            self.assertEqual(response.json()["amount"], "₹200")


if __name__ == "__main__":
    unittest.main()

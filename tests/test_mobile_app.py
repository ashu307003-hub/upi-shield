import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from backend.main import check_mobile_qr, mobile_capture_and_detect, mobile_login
from backend.models import AuthCredentials, CaptureRequest, QrCheckRequest


class MobileAppTests(unittest.IsolatedAsyncioTestCase):
    async def test_upi_qr_match_returns_recipient_risk_report(self):
        user = SimpleNamespace(id=1)
        intel = SimpleNamespace(confidence=0.82, source="test-feed")
        with (
            patch(
                "backend.main.get_settings",
                return_value=SimpleNamespace(
                    suspicious_threshold=0.35,
                    phishing_threshold=0.6,
                ),
            ),
            patch(
                "backend.main.find_threat_indicator",
                new_callable=AsyncMock,
                return_value=intel,
            ),
        ):
            result = await check_mobile_qr(
                QrCheckRequest(
                    payload=(
                        "upi://pay?pa=merchant%40upi&pn=Test%20Shop"
                        "&am=25.00&cu=INR"
                    )
                ),
                user,
            )

        self.assertEqual(result["status"], "blocked")
        self.assertEqual(result["verdict"], "phishing")
        self.assertEqual(result["score"], 0.82)
        self.assertEqual(result["report"]["payee_vpa"], "merchant@upi")
        self.assertEqual(result["report"]["payee_name"], "Test Shop")
        self.assertEqual(result["report"]["amount"], "25.00")

    async def test_unmatched_upi_qr_is_not_labeled_safe(self):
        with (
            patch(
                "backend.main.get_settings",
                return_value=SimpleNamespace(
                    suspicious_threshold=0.35,
                    phishing_threshold=0.6,
                ),
            ),
            patch(
                "backend.main.find_threat_indicator",
                new_callable=AsyncMock,
                return_value=None,
            ),
        ):
            result = await check_mobile_qr(
                QrCheckRequest(payload="upi://pay?pa=merchant%40upi&pn=Shop"),
                SimpleNamespace(id=1),
            )

        self.assertEqual(result["status"], "unknown")
        self.assertIsNone(result["verdict"])
        self.assertFalse(result["report"]["known_threat"])
        self.assertIn("not proof of safety", result["report"]["scope"])

    async def test_known_provider_handle_does_not_make_qr_safe(self):
        provider_reference = {
            "matches": [
                {
                    "id": "test-provider",
                    "name": "Test Provider",
                    "category": "upi_app",
                    "matched_by": "upi_handle_suffix",
                    "matched_value": "testhandle",
                    "sources": [
                        {
                            "name": "Official source",
                            "url": "https://provider.example",
                            "checked_on": "2026-11-29",
                        }
                    ],
                    "verified_on": "2026-11-29",
                }
            ],
            "caveat": "The payee is not verified.",
        }
        with (
            patch(
                "backend.main.get_settings",
                return_value=SimpleNamespace(
                    suspicious_threshold=0.35,
                    phishing_threshold=0.6,
                ),
            ),
            patch(
                "backend.main.find_threat_indicator",
                new_callable=AsyncMock,
                return_value=None,
            ),
            patch(
                "backend.main.provider_reference_for_vpa",
                return_value=provider_reference,
            ),
        ):
            result = await check_mobile_qr(
                QrCheckRequest(payload="upi://pay?pa=merchant%40testhandle"),
                SimpleNamespace(id=1),
            )

        self.assertEqual(result["status"], "unknown")
        self.assertIsNone(result["verdict"])
        self.assertEqual(result["score"], 0)
        self.assertEqual(
            result["report"]["provider_reference"],
            provider_reference,
        )

    async def test_web_link_in_qr_reuses_click_time_url_check(self):
        expected = {
            "status": "unknown",
            "verdict": None,
            "report": {"signals": []},
        }
        with patch(
            "backend.main.check_browser_url",
            new_callable=AsyncMock,
            return_value=expected,
        ) as check_url:
            result = await check_mobile_qr(
                QrCheckRequest(payload="https://merchant.example/pay"),
                SimpleNamespace(id=1),
            )

        self.assertEqual(result["report"]["input_type"], "qr_web_link")
        check_url.assert_awaited_once()

    async def test_mobile_login_requires_mfa_before_session_creation(self):
        user = SimpleNamespace(
            id=3,
            email="analyst@example.com",
            full_name="Test Analyst",
            account_type="professional",
        )
        challenge = {
            "mfa_setup_required": True,
            "challenge_token": "one-time-challenge",
            "totp_secret": "JBSWY3DPEHPK3PXP",
            "otpauth_uri": "otpauth://totp/UPI%20Shield",
        }
        credentials = AuthCredentials(
            email="analyst@example.com",
            password="long-password-123",
            account_type="professional",
        )
        with (
            patch(
                "backend.main.enforce_auth_rate_limit",
                new_callable=AsyncMock,
            ) as rate_limit,
            patch(
                "backend.main.authenticate_analyst",
                new_callable=AsyncMock,
                return_value=user,
            ),
            patch(
                "backend.main.begin_mfa_challenge",
                new_callable=AsyncMock,
                return_value=challenge,
            ) as begin_mfa,
            patch(
                "backend.main.create_session",
                new_callable=AsyncMock,
            ) as create_session,
        ):
            result = await mobile_login(credentials, SimpleNamespace())

        self.assertEqual(result, challenge)
        rate_limit.assert_awaited_once()
        begin_mfa.assert_awaited_once_with(user, "mobile")
        create_session.assert_not_awaited()

    async def test_mobile_website_check_saves_result_to_signed_in_user(self):
        user = SimpleNamespace(id=12)
        expected = {"id": 4, "url": "https://merchant.example/"}
        payload = CaptureRequest(
            url="https://merchant.example",
            brand_keywords=["UPI"],
        )
        with patch(
            "backend.main.run_capture",
            new_callable=AsyncMock,
            return_value=expected,
        ) as capture:
            result = await mobile_capture_and_detect(payload, user)

        self.assertEqual(result, expected)
        capture.assert_awaited_once_with(
            "https://merchant.example/",
            ["UPI"],
            user_id=12,
        )


if __name__ == "__main__":
    unittest.main()

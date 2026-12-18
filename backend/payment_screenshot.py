import re
from typing import Literal

from pydantic import BaseModel


Assessment = Literal[
    "analysis_unavailable",
    "not_enough_text",
    "not_payment_receipt",
    "warning_signs_detected",
    "payment_text_detected",
]

VisibleStatus = Literal[
    "not_detected",
    "pending_or_failed",
    "success_claimed",
]

PAYMENT_TERMS = re.compile(
    r"\b(?:upi|payment|paid|transfer|transaction|credited|debited|utr)\b|₹|\bINR\b|\bRs\.?",
    re.IGNORECASE,
)
PENDING_OR_FAILED = re.compile(
    r"\b(?:pending|processing|failed|failure|declined|unsuccessful|"
    r"not\s+completed|not\s+successful)\b",
    re.IGNORECASE,
)
SUCCESS_CLAIM = re.compile(
    r"\b(?:successful|successfully|paid|payment\s+complete(?:d)?|"
    r"transaction\s+complete(?:d)?|credited)\b",
    re.IGNORECASE,
)
DEMO_WORDING = re.compile(
    r"\b(?:demo|sample|test\s+transaction|training|mock)\b",
    re.IGNORECASE,
)
AMOUNT = re.compile(
    r"(?:₹|INR\b|Rs\.?)\s*([\d,]+(?:\.\d{1,2})?)",
    re.IGNORECASE,
)
UPI_ID = re.compile(
    r"\b([A-Z0-9][A-Z0-9._-]{1,63})@([A-Z][A-Z0-9.-]{1,31})\b",
    re.IGNORECASE,
)
REFERENCE = re.compile(
    r"\b(?:UPI\s*)?(?:UTR|ref(?:erence)?(?:\s*(?:no|number))?|"
    r"transaction\s*(?:id|no|number)|txn\s*(?:id|no|number))"
    r"\s*[:#-]?\s*([A-Z0-9-]{8,32})\b",
    re.IGNORECASE,
)

NOTICE = (
    "A screenshot cannot prove that money reached the recipient. Confirm the "
    "transaction in your bank or UPI app. Never share your UPI PIN or OTP."
)


class PaymentScreenshotReview(BaseModel):
    assessment: Assessment
    visible_status: VisibleStatus
    amount: str | None = None
    masked_upi_id: str | None = None
    reference_last_four: str | None = None
    signals: list[str]
    notice: str = NOTICE


def review_payment_screenshot_text(
    text: str,
    ocr_warning: str | None = None,
) -> PaymentScreenshotReview:
    if ocr_warning:
        return PaymentScreenshotReview(
            assessment="analysis_unavailable",
            visible_status="not_detected",
            signals=[
                "Text extraction is unavailable, so this screenshot could not be reviewed."
            ],
        )

    normalized_text = " ".join(text.split())[:6000]
    if len(normalized_text) < 8:
        return PaymentScreenshotReview(
            assessment="not_enough_text",
            visible_status="not_detected",
            signals=[
                "Not enough readable text was found. Try a full, clearer screenshot."
            ],
        )

    if not PAYMENT_TERMS.search(normalized_text):
        return PaymentScreenshotReview(
            assessment="not_payment_receipt",
            visible_status="not_detected",
            signals=[
                "No clear payment receipt wording was found in the screenshot."
            ],
        )

    pending_or_failed = bool(PENDING_OR_FAILED.search(normalized_text))
    success_claimed = bool(SUCCESS_CLAIM.search(normalized_text))
    demo_wording = bool(DEMO_WORDING.search(normalized_text))
    visible_status: VisibleStatus = (
        "pending_or_failed"
        if pending_or_failed
        else "success_claimed"
        if success_claimed
        else "not_detected"
    )

    if pending_or_failed or demo_wording:
        assessment: Assessment = "warning_signs_detected"
        signals = []
        if pending_or_failed:
            signals.append(
                "Visible text suggests a pending or failed payment. Do not treat it as paid."
            )
        if demo_wording:
            signals.append(
                "The screenshot contains demo, sample, or test wording."
            )
    else:
        assessment = "payment_text_detected"
        signals = [
            (
                "The screenshot claims a successful payment."
                if success_claimed
                else "Payment-related text was found, but no final payment status was detected."
            ),
            "This text was not checked against a bank or payment provider.",
        ]

    amount_match = AMOUNT.search(normalized_text)
    amount = (
        f"₹{amount_match.group(1).replace(',', '')}"
        if amount_match
        else None
    )

    upi_match = UPI_ID.search(normalized_text)
    masked_upi_id = (
        f"{upi_match.group(1)[0]}***@{upi_match.group(2).lower()}"
        if upi_match
        else None
    )

    reference_match = REFERENCE.search(normalized_text)
    reference_last_four = (
        reference_match.group(1)[-4:]
        if reference_match
        else None
    )

    return PaymentScreenshotReview(
        assessment=assessment,
        visible_status=visible_status,
        amount=amount,
        masked_upi_id=masked_upi_id,
        reference_last_four=reference_last_four,
        signals=signals,
    )

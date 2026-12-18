import { FormEvent, useState } from "react";
import { paymentsApi } from "../lib/api/payments";
import type { PaymentScreenshotReview } from "../lib/api/payments";

const assessmentLabels: Record<PaymentScreenshotReview["assessment"], string> = {
  analysis_unavailable: "Text review unavailable",
  not_enough_text: "Not enough readable text",
  not_payment_receipt: "No payment receipt text found",
  warning_signs_detected: "Warning wording found",
  payment_text_detected: "Payment-related text found",
};

export function PaymentScreenshotChecker() {
  const [file, setFile] = useState<File | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [review, setReview] = useState<PaymentScreenshotReview | null>(null);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!file) {
      setError("Choose a payment screenshot first.");
      return;
    }

    setLoading(true);
    setError("");
    setReview(null);

    const formData = new FormData();
    formData.append("screenshot", file);

    try {
      setReview(await paymentsApi.checkScreenshot(formData));
    } catch (requestError) {
      const isNetworkError =
        requestError instanceof TypeError &&
        /failed to fetch|networkerror|load failed/i.test(requestError.message);
      setError(
        isNetworkError
          ? "Could not connect to UPI Shield. Check your internet connection, wait for the service to start, and try again. This screenshot was not reviewed."
          : requestError instanceof Error
            ? requestError.message
            : "Could not review this payment screenshot. Try again."
      );
    } finally {
      setLoading(false);
    }
  }

  return (
    <section className="panel analyzer-panel">
      <div className="eyebrow">PAYMENT SCREENSHOT REVIEW</div>
      <h2>Check a payment screenshot</h2>
      <p>
        Review readable payment wording and a few masked details. The image is
        processed for this check and is not saved by this feature.
      </p>

      <form className="analyzer-form screenshot-upload-form" onSubmit={submit}>
        <label>
          Payment screenshot
          <input
            className="input file-input"
            type="file"
            accept="image/png,image/jpeg,image/webp"
            onChange={(event) => {
              setFile(event.target.files?.[0] ?? null);
              setError("");
              setReview(null);
            }}
          />
        </label>
        <button className="button primary" disabled={!file || loading}>
          {loading
            ? "Reviewing…"
            : file && error
              ? "Try again"
              : "Review payment screenshot"}
        </button>
      </form>

      <p className="payment-review-caveat">
        A screenshot cannot confirm that money reached the recipient. Verify
        the transaction in your bank or UPI app. Never upload an image showing
        your UPI PIN or OTP.
      </p>

      {error ? (
        <p className="payment-review-error" role="alert">
          {error}
        </p>
      ) : null}

      {review ? (
        <div className="payment-review-result" role="status" aria-live="polite">
          <h3>{assessmentLabels[review.assessment]}</h3>
          {review.visible_status !== "not_detected" ? (
            <p>
              Visible status:{" "}
              {review.visible_status === "success_claimed"
                ? "the screenshot claims success"
                : "pending or failed"}
            </p>
          ) : null}
          {review.amount ? <p>Visible amount: {review.amount}</p> : null}
          {review.masked_upi_id ? (
            <p>UPI ID in image: {review.masked_upi_id}</p>
          ) : null}
          {review.reference_last_four ? (
            <p>Reference ending: {review.reference_last_four}</p>
          ) : null}
          <ul>
            {review.signals.map((signal) => (
              <li key={signal}>{signal}</li>
            ))}
          </ul>
          <p className="payment-review-caveat">{review.notice}</p>
        </div>
      ) : null}
    </section>
  );
}

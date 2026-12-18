import { apiRequest } from "./client";

export type PaymentScreenshotReview = {
  assessment:
    | "analysis_unavailable"
    | "not_enough_text"
    | "not_payment_receipt"
    | "warning_signs_detected"
    | "payment_text_detected";
  visible_status: "not_detected" | "pending_or_failed" | "success_claimed";
  amount: string | null;
  masked_upi_id: string | null;
  reference_last_four: string | null;
  signals: string[];
  notice: string;
};

export const paymentsApi = {
  checkScreenshot: (formData: FormData) =>
    apiRequest<PaymentScreenshotReview>("/payment-screenshot/check", {
      method: "POST",
      credentials: "include",
      body: formData,
    }),
};

import { File } from "expo-file-system";
import * as SecureStore from "expo-secure-store";

const SESSION_KEY = "upi-shield-session-token";
const READ_REQUEST_TIMEOUT_MS = 45_000;
const WRITE_REQUEST_TIMEOUT_MS = 90_000;
const READ_RETRY_DELAY_MS = 500;
const RETRYABLE_READ_STATUSES = new Set([502, 503, 504]);

export type Analyst = {
  id: number;
  email: string;
  full_name: string;
  is_admin: boolean;
  mobile_number: string;
  account_type: "student" | "professional";
  academic_session: string;
  institution: string;
  department: string;
  course: string;
  study_year: string;
  has_student_id_document: boolean;
  employer: string;
  job_title: string;
  employment_type: string;
  employee_id: string;
  is_verified: boolean;
  created_at: string | null;
};

export type LoginResult =
  | {
      kind: "authenticated";
      user: Analyst;
      sessionToken: string;
    }
  | {
      kind: "mfa";
      challengeToken: string;
    };

export type MfaCompletionResult = {
  kind: "authenticated";
  user: Analyst;
  sessionToken: string;
};

export class ApiError extends Error {
    constructor(
      message: string,
      readonly status: number,
    ) {
      super(message);
      this.name = "ApiError";
    }
}

export function sessionRestoreErrorMessage(error: unknown): string {
  if (error instanceof ApiError && error.status === 401) {
    return "Your saved sign-in has expired. Sign in again.";
  }
  return "Could not reconnect. Check your connection and sign in again.";
}

export type RiskReport = {
  url?: string;
  input_type?: string;
  payee_vpa?: string;
  payee_name?: string | null;
  amount?: string | null;
  currency?: string | null;
  risk_score?: number | null;
  risk_level?: string;
  known_threat?: boolean;
  signals?: string[];
  scope?: string;
  checked_at?: string;
  provider_reference?: {
    matches: ProviderReferenceMatch[];
    caveat: string;
  };
  provider_references?: ProviderReferenceMatch[];
};

export type ProviderReferenceMatch = {
  id: string;
  name: string;
  category: string;
  matched_by: string;
  matched_value: string;
  sources: {
    name: string;
    url: string;
    checked_on: string;
  }[];
  reviewed_on: string;
};

export type RiskResult = {
  status: "blocked" | "unknown" | "unavailable";
  verdict: string | null;
  score: number | null;
  score_label: string | null;
  risk_level?: string;
  reason: string | null;
  report: RiskReport;
};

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

export type ScamNewsItem = {
  id: number;
  title: string;
  source_name: string;
  source_url: string;
  image_url: string | null;
  published_at: string | null;
  imported_at: string | null;
  verification_status: "unverified";
};

export type ScamNewsFeed = {
  items: ScamNewsItem[];
  last_checked_at: string | null;
  failed_sources: string[];
};

export type Dashboard = {
  user: Analyst;
  totals: {
    detections: number;
    phishing: number;
    suspicious: number;
  };
  recent: {
    id: number;
    url: string;
    brand: string | null;
    score: number;
    verdict: string;
    created_at: string | null;
  }[];
};

export type WebsiteDetection = {
  id: number;
  url: string;
  brand: string | null;
  score: number;
  verdict: string;
  created_at: string | null;
  screenshot_url: string;
};

export type AdminWorkItem = {
  id: string;
  title: string;
  area: string;
  kind: "feature" | "completed" | "follow_up";
  priority: "high" | "medium" | "low" | null;
  status:
    | "complete"
    | "implemented"
    | "open"
    | "in_progress"
    | "blocked"
    | "needs_verification"
    | "audit";
  verification: "confirmed" | "partial" | "pending" | "blocked";
  summary: string;
  evidence: string;
  acceptance_criteria: string[];
};

export type AdminWorkItemsResponse = {
  as_of: string;
  items: AdminWorkItem[];
};

export type AdminOverview = {
  activity_retention_days: number;
  accounts: {
    total: number;
    verified: number;
    pending_email_confirmation: number;
    registrations_in_retention_window: number;
  };
  visits: {
    page_views_in_retention_window: number;
    page_views_last_30_days: number;
    by_page: { path: string; views: number }[];
  };
  logins_in_retention_window: number;
  detections_stored: number;
  feature_usage: { feature: string; uses: number }[];
};

export type AdminUser = {
  id: number;
  full_name: string;
  email: string;
  mobile_number: string;
  email_verified: boolean;
  created_at: string | null;
  last_login_at: string | null;
  login_count: number;
};

export type AdminEvent = {
  id: number;
  event_type: string;
  created_at: string | null;
  user_email: string | null;
  user_name: string | null;
  details: Record<string, unknown>;
};

export async function readSessionToken(): Promise<string | null> {
  return SecureStore.getItemAsync(SESSION_KEY);
}

function wait(milliseconds: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
}

async function fetchWithRecovery(
  input: string,
  init: RequestInit,
  timeoutMs?: number,
): Promise<Response> {
  const method = (init.method ?? "GET").toUpperCase();
  const canRetry = method === "GET" || method === "HEAD";
  const attempts = canRetry ? 2 : 1;
  const requestTimeoutMs =
    timeoutMs ??
    (canRetry ? READ_REQUEST_TIMEOUT_MS : WRITE_REQUEST_TIMEOUT_MS);
  const callerSignal = init.signal;

  for (let attempt = 0; attempt < attempts; attempt += 1) {
    const controller = new AbortController();
    let timedOut = false;
    let retryableFailure = false;
    let requestError: unknown;
    const abortFromCaller = () => controller.abort(callerSignal?.reason);

    if (callerSignal?.aborted) {
      abortFromCaller();
    } else {
      callerSignal?.addEventListener("abort", abortFromCaller, { once: true });
    }

    const timeoutId = setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, requestTimeoutMs);

    try {
      const response = await fetch(input, {
        ...init,
        signal: controller.signal,
      });
      if (
        canRetry &&
        attempt + 1 < attempts &&
        RETRYABLE_READ_STATUSES.has(response.status)
      ) {
        await response.body?.cancel();
        retryableFailure = true;
      } else {
        return response;
      }
    } catch (error) {
      requestError = error;
      retryableFailure =
        !callerSignal?.aborted &&
        (timedOut || error instanceof TypeError);
    } finally {
      clearTimeout(timeoutId);
      callerSignal?.removeEventListener("abort", abortFromCaller);
    }

    if (callerSignal?.aborted) {
      throw requestError;
    }

    if (retryableFailure && attempt + 1 < attempts) {
      await wait(READ_RETRY_DELAY_MS);
      continue;
    }

    const message = timedOut
      ? canRetry
        ? "The service is taking longer than expected. It may be starting after inactivity; please try again shortly."
        : "The request timed out. Check whether it completed before submitting it again."
      : canRetry
        ? "Could not connect to UPI Shield. Check your connection and try again."
        : "Could not confirm the response. Check whether the action completed before repeating it.";

    if (timedOut || requestError instanceof TypeError) {
      throw new ApiError(message, timedOut ? 408 : 0);
    }

    throw requestError;
  }

  throw new ApiError("Could not connect to UPI Shield.", 0);
}

async function request<T>(
  apiUrl: string,
  path: string,
  token?: string | null,
  init: RequestInit = {},
  timeoutMs?: number,
): Promise<T> {
  const headers = new Headers(init.headers);
  headers.set("Accept", "application/json");
  if (typeof init.body === "string") {
    headers.set("Content-Type", "application/json");
  }
  if (token) headers.set("Authorization", `Bearer ${token}`);

  const response = await fetchWithRecovery(`${apiUrl}${path}`, {
    ...init,
    headers,
  }, timeoutMs);
  let text: string;
  try {
    text = await response.text();
  } catch (error) {
    if (error instanceof TypeError) {
      throw new ApiError(
        "Could not read the UPI Shield response. Check your connection before retrying.",
        0,
      );
    }
    throw error;
  }
  let payload: Record<string, unknown> = {};
  if (text) {
    try {
      payload = JSON.parse(text) as Record<string, unknown>;
    } catch {
      throw new Error(`The API returned an invalid response (${response.status}).`);
    }
  }
  if (!response.ok) {
    const detail = payload.detail;
    const message =
      typeof detail === "string"
        ? detail
        : response.status === 401
          ? "Your sign-in has expired. Sign in again."
          : `Request failed (${response.status}).`;
    throw new ApiError(message, response.status);
  }
  return payload as T;
}

export async function login(
  apiUrl: string,
  identifier: string,
  password: string,
): Promise<LoginResult> {
  const response = await request<{
    user?: Analyst;
    session_token?: string;
    mfa_required?: boolean;
    challenge_token?: string;
  }>(apiUrl, "/mobile/auth/login", null, {
    method: "POST",
    body: JSON.stringify({
      identifier: identifier.trim(),
      password,
    }),
  });
  if (response.mfa_required) {
    if (!response.challenge_token) {
      throw new Error("The API returned an incomplete multi-factor challenge.");
    }
    return {
      kind: "mfa",
      challengeToken: response.challenge_token,
    };
  }
  if (!response.user || !response.session_token) {
    throw new Error("The API returned an incomplete sign-in response.");
  }
  await SecureStore.setItemAsync(SESSION_KEY, response.session_token);
  return {
    kind: "authenticated",
    user: response.user,
    sessionToken: response.session_token,
  };
}

export async function register(
  apiUrl: string,
  account: {
    fullName: string;
    mobileNumber: string;
    email: string;
    password: string;
  },
): Promise<{ message: string; email: string }> {
  return request(apiUrl, "/mobile/auth/register", null, {
    method: "POST",
    body: JSON.stringify({
      full_name: account.fullName,
      mobile_number: account.mobileNumber,
      email: account.email.trim(),
      password: account.password,
    }),
  });
}

export async function completeMfa(
  apiUrl: string,
  challengeToken: string,
  code: string,
): Promise<MfaCompletionResult> {
  const response = await request<{
    user?: Analyst;
    session_token?: string;
  }>(apiUrl, "/auth/mfa/complete", null, {
    method: "POST",
    body: JSON.stringify({
      challenge_token: challengeToken,
      code,
    }),
  });
  if (!response.user || !response.session_token) {
    throw new Error("The API returned an incomplete multi-factor response.");
  }
  await SecureStore.setItemAsync(SESSION_KEY, response.session_token);
  return {
    kind: "authenticated",
    user: response.user,
    sessionToken: response.session_token,
  };
}

export async function requestPasswordReset(
  apiUrl: string,
  identifier: string,
): Promise<string> {
  const response = await request<{ message: string }>(
    apiUrl,
    "/auth/forgot-password",
    null,
    {
      method: "POST",
    body: JSON.stringify({ identifier: identifier.trim() }),
    },
  );
  return response.message;
}

export async function resetPassword(
  apiUrl: string,
  token: string,
  password: string,
): Promise<string> {
  const response = await request<{ message: string }>(
    apiUrl,
    "/auth/reset-password",
    null,
    {
      method: "POST",
      body: JSON.stringify({ token: token.trim(), password }),
    },
  );
  return response.message;
}

export async function getAnalyst(
  apiUrl: string,
  token: string,
): Promise<Analyst> {
  const response = await request<{ user: Analyst }>(
    apiUrl,
    "/auth/me",
    token,
  );
  return response.user;
}

export async function logout(apiUrl: string, token: string): Promise<void> {
  try {
    await request<void>(apiUrl, "/mobile/auth/logout", token, {
      method: "POST",
    });
  } catch (error) {
    if (!(error instanceof ApiError) || error.status !== 401) {
      throw error;
    }
  }
  await SecureStore.deleteItemAsync(SESSION_KEY);
}

export async function getDashboard(
  apiUrl: string,
  token: string,
): Promise<Dashboard> {
  return request<Dashboard>(apiUrl, "/mobile/dashboard", token);
}

export async function getScamNews(apiUrl: string): Promise<ScamNewsFeed> {
  return request<ScamNewsFeed>(apiUrl, "/community/news");
}

export async function captureWebsite(
  apiUrl: string,
  token: string,
  url: string,
  brandKeywords: string[],
): Promise<WebsiteDetection> {
  return request<WebsiteDetection>(apiUrl, "/mobile/captures", token, {
    method: "POST",
    body: JSON.stringify({
      url: url.trim(),
      brand_keywords: brandKeywords,
    }),
  });
}

export async function checkPaymentScreenshot(
  apiUrl: string,
  token: string,
  screenshot: {
    uri: string;
    fileName?: string | null;
    mimeType?: string | null;
  },
): Promise<PaymentScreenshotReview> {
  const fileName =
    screenshot.fileName ||
    screenshot.uri.split(/[?#]/, 1)[0].split("/").pop() ||
    "";
  const extension = fileName.toLowerCase().split(".").pop();
  const mimeType =
    screenshot.mimeType?.toLowerCase() ||
    (extension === "png"
      ? "image/png"
      : extension === "webp"
        ? "image/webp"
        : extension === "jpg" || extension === "jpeg"
          ? "image/jpeg"
          : null);
  if (!mimeType || !["image/jpeg", "image/png", "image/webp"].includes(mimeType)) {
    throw new Error("Choose a PNG, JPEG, or WebP screenshot.");
  }

  const formData = new FormData();
  const file = new File(screenshot.uri);
  formData.append(
    "screenshot",
    file,
    fileName || `payment-screenshot.${extensionForMimeType(mimeType)}`,
  );
  return request<PaymentScreenshotReview>(
    apiUrl,
    "/mobile/payment-screenshot/check",
    token,
    {
      method: "POST",
      body: formData,
    },
  );
}

function extensionForMimeType(mimeType: string): string {
  if (mimeType === "image/png") return "png";
  if (mimeType === "image/webp") return "webp";
  return "jpg";
}

export async function getAdminData(
  apiUrl: string,
  token: string,
): Promise<{
  overview: AdminOverview;
  users: AdminUser[];
  events: AdminEvent[];
  work_items: AdminWorkItem[];
  work_items_as_of: string;
}> {
  const [overview, userResponse, activityResponse, workItemsResponse] = await Promise.all([
    request<AdminOverview>(apiUrl, "/admin/overview", token),
    request<{ users: AdminUser[] }>(apiUrl, "/admin/users?limit=100", token),
    request<{ events: AdminEvent[] }>(apiUrl, "/admin/activity?limit=20", token),
    request<AdminWorkItemsResponse>(apiUrl, "/admin/work-items", token),
  ]);
  return {
    overview,
    users: userResponse.users,
    events: activityResponse.events,
    work_items: workItemsResponse.items,
    work_items_as_of: workItemsResponse.as_of,
  };
}

export async function checkLink(
  apiUrl: string,
  token: string,
  target: string,
): Promise<RiskResult> {
  const value = target.trim();
  if (value.toLowerCase().startsWith("upi://")) {
    return request<RiskResult>(apiUrl, "/mobile/check-qr", token, {
      method: "POST",
      body: JSON.stringify({ payload: value }),
    });
  }
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    throw new Error("Enter or scan a complete web link.");
  }
  if (!["http:", "https:"].includes(parsed.protocol)) {
    throw new Error("Only web links and supported UPI payment QR codes can be checked.");
  }
  return request<RiskResult>(apiUrl, "/browser/check", token, {
    method: "POST",
    body: JSON.stringify({ url: parsed.href }),
  });
}

export async function checkQr(
  apiUrl: string,
  token: string,
  payload: string,
): Promise<RiskResult> {
  return request<RiskResult>(apiUrl, "/mobile/check-qr", token, {
    method: "POST",
    body: JSON.stringify({ payload }),
  });
}

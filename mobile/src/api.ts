import * as SecureStore from "expo-secure-store";

const SESSION_KEY = "upi-shield-session-token";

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
      setupRequired: boolean;
      totpSecret?: string;
      otpAuthUri?: string;
    };

export type MfaCompletionResult =
  | {
      kind: "authenticated";
      user: Analyst;
      sessionToken: string;
    }
  | {
      kind: "setup";
      recoveryCodes: string[];
      acknowledgementToken: string;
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

export type Dashboard = {
  user: Analyst;
  totals: {
    detections: number;
    phishing: number;
    suspicious: number;
  };
  recent: Array<{
    id: number;
    url: string;
    brand: string | null;
    score: number;
    verdict: string;
    created_at: string | null;
  }>;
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

export type GraphNode = {
  id: string;
  label: string;
  type: string;
};

export type GraphSnapshot = {
  nodes: GraphNode[];
  links: Array<{
    source: string;
    target: string;
    relation?: string;
  }>;
};

export type GraphCluster = {
  cluster_id: string;
  size: number;
  nodes: string[];
  confidence_percent: number;
  confidence_level: string;
  evidence: string[];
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
    by_page: Array<{ path: string; views: number }>;
  };
  logins_in_retention_window: number;
  detections_stored: number;
  feature_usage: Array<{ feature: string; uses: number }>;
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

async function request<T>(
  apiUrl: string,
  path: string,
  token?: string | null,
  init: RequestInit = {},
): Promise<T> {
  const headers = new Headers(init.headers);
  headers.set("Accept", "application/json");
  if (init.body) headers.set("Content-Type", "application/json");
  if (token) headers.set("Authorization", `Bearer ${token}`);

  const response = await fetch(`${apiUrl}${path}`, {
    ...init,
    headers,
  });
  const text = await response.text();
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
    mfa_setup_required?: boolean;
    challenge_token?: string;
    totp_secret?: string;
    otpauth_uri?: string;
  }>(apiUrl, "/mobile/auth/login", null, {
    method: "POST",
    body: JSON.stringify({
      identifier: identifier.trim(),
      password,
    }),
  });
  if (response.mfa_setup_required || response.mfa_required) {
    if (!response.challenge_token) {
      throw new Error("The API returned an incomplete multi-factor challenge.");
    }
    return {
      kind: "mfa",
      challengeToken: response.challenge_token,
      setupRequired: response.mfa_setup_required === true,
      totpSecret: response.totp_secret,
      otpAuthUri: response.otpauth_uri,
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
    setup_complete?: boolean;
    recovery_codes?: string[];
    acknowledgement_token?: string;
  }>(apiUrl, "/auth/mfa/complete", null, {
    method: "POST",
    body: JSON.stringify({
      challenge_token: challengeToken,
      code,
    }),
  });
  if (response.setup_complete) {
    if (!response.recovery_codes?.length || !response.acknowledgement_token) {
      throw new Error("The API returned incomplete recovery information.");
    }
    return {
      kind: "setup",
      recoveryCodes: response.recovery_codes,
      acknowledgementToken: response.acknowledgement_token,
    };
  }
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

export async function confirmMfa(
  apiUrl: string,
  acknowledgementToken: string,
): Promise<{ user: Analyst; sessionToken: string }> {
  const response = await request<{
    user: Analyst;
    session_token: string;
  }>(apiUrl, "/auth/mfa/confirm", null, {
    method: "POST",
    body: JSON.stringify({
      acknowledgement_token: acknowledgementToken,
    }),
  });
  await SecureStore.setItemAsync(SESSION_KEY, response.session_token);
  return { user: response.user, sessionToken: response.session_token };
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

export async function getGraph(
  apiUrl: string,
  token: string,
): Promise<GraphSnapshot> {
  return request<GraphSnapshot>(apiUrl, "/graph", token);
}

export async function getGraphClusters(
  apiUrl: string,
  token: string,
): Promise<{ clusters: GraphCluster[]; total_clusters: number }> {
  return request<{ clusters: GraphCluster[]; total_clusters: number }>(
    apiUrl,
    "/graph/clusters",
    token,
  );
}

export async function getAdminData(
  apiUrl: string,
  token: string,
): Promise<{
  overview: AdminOverview;
  users: AdminUser[];
  events: AdminEvent[];
}> {
  const [overview, userResponse, activityResponse] = await Promise.all([
    request<AdminOverview>(apiUrl, "/admin/overview", token),
    request<{ users: AdminUser[] }>(apiUrl, "/admin/users?limit=100", token),
    request<{ events: AdminEvent[] }>(apiUrl, "/admin/activity?limit=20", token),
  ]);
  return {
    overview,
    users: userResponse.users,
    events: activityResponse.events,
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

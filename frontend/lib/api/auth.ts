import type { Analyst } from "../auth-context";
import { apiRequest } from "./client";

export type AuthenticatedResponse = {
  user: Analyst;
  session_token?: string;
};

export type MfaChallengeResponse =
  | {
      mfa_required: true;
      challenge_token: string;
    }
  | {
      mfa_setup_required: true;
      challenge_token: string;
      totp_secret: string;
      otpauth_uri: string;
    };

export type AuthResponse = AuthenticatedResponse | MfaChallengeResponse;

export type MfaCompletionResponse =
  | AuthenticatedResponse
  | {
      setup_complete: true;
      recovery_codes: string[];
      acknowledgement_token: string;
    };

export const authApi = {
  currentUser: () =>
    apiRequest<{ user: Analyst }>("/auth/me", { credentials: "include" }),

  verifyEmail: (token: string) =>
    apiRequest<void>("/auth/verify", {
      method: "POST",
      body: JSON.stringify({ token }),
    }),

  login: (
    identifier: string,
    password: string,
    portal: "admin" | "user" = "user",
  ) =>
    apiRequest<AuthResponse>(
      portal === "admin" ? "/auth/admin/login" : "/auth/login",
      {
        method: "POST",
        credentials: "include",
        body: JSON.stringify({
          identifier,
          password,
        }),
      },
    ),

  completeMfa: (challengeToken: string, code: string) =>
    apiRequest<MfaCompletionResponse>("/auth/mfa/complete", {
      method: "POST",
      credentials: "include",
      body: JSON.stringify({
        challenge_token: challengeToken,
        code,
      }),
    }),

  confirmMfa: (acknowledgementToken: string) =>
    apiRequest<AuthenticatedResponse>("/auth/mfa/confirm", {
      method: "POST",
      credentials: "include",
      body: JSON.stringify({
        acknowledgement_token: acknowledgementToken,
      }),
    }),

  register: (formData: FormData) =>
    apiRequest<unknown>("/auth/register", {
      method: "POST",
      credentials: "include",
      body: formData,
    }),

  resendVerification: (email: string) =>
    apiRequest<{ message?: string }>("/auth/resend-verification", {
      method: "POST",
      body: JSON.stringify({ email }),
    }),

  requestPasswordReset: (identifier: string) =>
    apiRequest<{ message: string }>("/auth/forgot-password", {
      method: "POST",
      body: JSON.stringify({ identifier }),
    }),

  resetPassword: (token: string, password: string) =>
    apiRequest<void>("/auth/reset-password", {
      method: "POST",
      body: JSON.stringify({ token, password }),
    }),

  logout: () =>
    apiRequest<void>("/auth/logout", {
      method: "POST",
      credentials: "include",
      body: "{}",
    }),
};

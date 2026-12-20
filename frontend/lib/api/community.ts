import { apiBlob, apiRequest } from "./client";

export type CommunityFeedback = {
  id: number;
  context: "website" | "app";
  name: string;
  text: string;
};

export type ScamAlert = {
  id: number;
  title: string;
  summary: string;
  source_name: string;
  source_url: string;
  published_at: string | null;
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

export type CommunitySubmission = {
  id: number;
  kind: "feedback" | "scam_report";
  context: "website" | "app" | null;
  title: string | null;
  message: string;
  name: string | null;
  email: string | null;
  website_url: string | null;
  showcase_consent: boolean;
  has_evidence: boolean;
  status: "pending" | "reviewed" | "published" | "rejected";
  created_at: string | null;
};

export type CommunityResponse = { message: string };

export const communityApi = {
  submitFeedback: (payload: {
    context: "website" | "app";
    message: string;
    name?: string;
    email?: string;
    showcase_consent: boolean;
  }) =>
    apiRequest<CommunityResponse>("/community/feedback", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  submitScamReport: (payload: FormData) =>
    apiRequest<CommunityResponse>("/community/scam-reports", {
      method: "POST",
      body: payload,
    }),

  showcase: () =>
    apiRequest<{ items: CommunityFeedback[] }>("/community/showcase"),

  alerts: () => apiRequest<{ items: ScamAlert[] }>("/community/alerts"),

  news: () =>
    apiRequest<{
      items: ScamNewsItem[];
      last_checked_at: string | null;
      failed_sources: string[];
    }>(
      "/community/news",
    ),

  subscribe: (email: string) =>
    apiRequest<CommunityResponse>("/community/newsletter/subscribe", {
      method: "POST",
      body: JSON.stringify({ email }),
    }),

  confirmSubscription: (token: string) =>
    apiRequest<CommunityResponse>("/community/newsletter/confirm", {
      method: "POST",
      body: JSON.stringify({ token }),
    }),

  unsubscribe: (token: string) =>
    apiRequest<CommunityResponse>("/community/newsletter/unsubscribe", {
      method: "POST",
      body: JSON.stringify({ token }),
    }),

  adminSubmissions: () =>
    apiRequest<{ items: CommunitySubmission[] }>(
      "/admin/community/submissions?status=pending",
      { credentials: "include" },
    ),

  reviewSubmission: (
    id: number,
    payload: {
      status: "reviewed" | "published" | "rejected";
      public_text?: string;
    },
  ) =>
    apiRequest<CommunityResponse>(`/admin/community/submissions/${id}`, {
      method: "PATCH",
      credentials: "include",
      body: JSON.stringify(payload),
    }),

  publishAlert: (payload: {
    title: string;
    summary: string;
    source_name: string;
    source_url: string;
  }) =>
    apiRequest<{ message: string; alert_id: number }>("/admin/community/alerts", {
      method: "POST",
      credentials: "include",
      body: JSON.stringify(payload),
    }),

  evidence: (id: number) =>
    apiBlob(`/admin/community/submissions/${id}/evidence`, {
      credentials: "include",
    }),
};

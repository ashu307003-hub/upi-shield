import { apiRequest } from "./client";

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

export const adminApi = {
  overview: <T,>() =>
    apiRequest<T>("/admin/overview", { credentials: "include" }),

  workItems: () =>
    apiRequest<AdminWorkItemsResponse>("/admin/work-items", {
      credentials: "include",
    }),

  users: <T,>() =>
    apiRequest<T>("/admin/users?limit=100", { credentials: "include" }),

  activity: <T,>() =>
    apiRequest<T>("/admin/activity?limit=100", { credentials: "include" }),
};

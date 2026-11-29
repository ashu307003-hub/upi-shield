import { apiRequest } from "./client";

export const systemApi = {
  health: <T,>() => apiRequest<T>("/health"),

  recordVisit: (path: string) =>
    apiRequest<void>("/analytics/visit", {
      method: "POST",
      body: JSON.stringify({ path }),
    }),
};

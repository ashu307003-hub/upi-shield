import { apiBlob, apiRequest } from "./client";

export const detectionsApi = {
  list: <T,>() =>
    apiRequest<T[]>("/detections", { credentials: "include" }),

  get: <T,>(id: string | number) =>
    apiRequest<T>(`/detections/${encodeURIComponent(String(id))}`, {
      credentials: "include",
    }),

  capture: <T,>(body: {
    url: string;
    brand_keywords: string[];
  }) =>
    apiRequest<T>("/captures", {
      method: "POST",
      credentials: "include",
      body: JSON.stringify(body),
    }),

  analyzeScreenshot: <T,>(formData: FormData) =>
    apiRequest<T>("/analyze-upload", {
      method: "POST",
      credentials: "include",
      body: formData,
    }),

  inspectApp: <T,>(formData: FormData) =>
    apiRequest<T>("/apps/inspect-upload", {
      method: "POST",
      credentials: "include",
      body: formData,
    }),

  evaluation: <T,>() =>
    apiRequest<T>("/evaluation", { credentials: "include" }),

  report: (section: string) =>
    apiBlob(`/reports?section=${encodeURIComponent(section)}`, {
      credentials: "include",
    }),
};

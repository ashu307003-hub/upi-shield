import { apiRequest } from "./client";

export const adminApi = {
  overview: <T,>() =>
    apiRequest<T>("/admin/overview", { credentials: "include" }),

  users: <T,>() =>
    apiRequest<T>("/admin/users?limit=100", { credentials: "include" }),

  activity: <T,>() =>
    apiRequest<T>("/admin/activity?limit=100", { credentials: "include" }),
};

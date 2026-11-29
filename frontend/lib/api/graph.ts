import { apiRequest } from "./client";

export const graphApi = {
  graph: <T,>() => apiRequest<T>("/graph", { credentials: "include" }),
  clusters: <T,>() =>
    apiRequest<T>("/graph/clusters", { credentials: "include" }),
};

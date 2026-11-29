const API_BASE_URL =
  process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8000";

export class ApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly detail: unknown
  ) {
    super(message);
    this.name = "ApiError";
  }
}

function formatDetail(detail: unknown): string | null {
  if (typeof detail === "string") return detail;

  if (Array.isArray(detail)) {
    const messages = detail.flatMap((item: unknown) => {
      if (typeof item !== "object" || item === null || !("msg" in item)) {
        return [];
      }

      const message = item.msg;
      if (typeof message !== "string") return [];
      const location =
        "loc" in item && Array.isArray(item.loc)
          ? item.loc
              .filter((part: unknown): part is string => typeof part === "string")
              .join(".")
          : "";

      return [location ? `${location}: ${message}` : message];
    });

    return messages.length > 0 ? messages.join("; ") : null;
  }

  if (typeof detail === "object" && detail !== null && "message" in detail) {
    return typeof detail.message === "string" ? detail.message : null;
  }

  return null;
}

function apiPath(path: string) {
  return `${API_BASE_URL.replace(/\/+$/, "")}/${path.replace(/^\/+/, "")}`;
}

export function apiUrl(path: string) {
  return apiPath(path);
}

async function throwApiError(response: Response): Promise<never> {
  let payload: unknown = null;
  try {
    payload = await response.json();
  } catch {
    // Error responses may have an empty or non-JSON body.
  }

  const detail =
    typeof payload === "object" && payload !== null && "detail" in payload
      ? payload.detail
      : payload;
  const message =
    formatDetail(detail) ??
    `Request failed (${response.status}${response.statusText ? ` ${response.statusText}` : ""})`;

  throw new ApiError(message, response.status, detail);
}

export async function apiRequest<T>(
  path: string,
  init: RequestInit = {}
): Promise<T> {
  const headers = new Headers(init.headers);
  if (typeof init.body === "string" && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  const response = await fetch(apiPath(path), {
    ...init,
    headers,
  });

  if (!response.ok) {
    await throwApiError(response);
  }
  if (response.status === 204) {
    return undefined as T;
  }

  return (await response.json()) as T;
}

export async function apiBlob(
  path: string,
  init: RequestInit = {}
): Promise<{ blob: Blob; contentType: string | null }> {
  const response = await fetch(apiPath(path), init);
  if (!response.ok) {
    await throwApiError(response);
  }

  return {
    blob: await response.blob(),
    contentType: response.headers.get("content-type"),
  };
}

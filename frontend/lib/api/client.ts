const API_BASE_URL =
  process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8000";
const READ_REQUEST_TIMEOUT_MS = 45_000;
const WRITE_REQUEST_TIMEOUT_MS = 90_000;
const READ_RETRY_DELAY_MS = 500;
const RETRYABLE_READ_STATUSES = new Set([502, 503, 504]);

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

function wait(milliseconds: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
}

async function fetchWithRecovery(
  input: string,
  init: RequestInit,
  timeoutMs?: number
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
      throw new ApiError(message, timedOut ? 408 : 0, requestError);
    }

    throw requestError;
  }

  throw new ApiError("Could not connect to UPI Shield.", 0, null);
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
  init: RequestInit = {},
  timeoutMs?: number
): Promise<T> {
  const headers = new Headers(init.headers);
  if (typeof init.body === "string" && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  const response = await fetchWithRecovery(apiPath(path), {
    ...init,
    headers,
  }, timeoutMs);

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
  init: RequestInit = {},
  timeoutMs?: number
): Promise<{ blob: Blob; contentType: string | null }> {
  const response = await fetchWithRecovery(apiPath(path), init, timeoutMs);
  if (!response.ok) {
    await throwApiError(response);
  }

  return {
    blob: await response.blob(),
    contentType: response.headers.get("content-type"),
  };
}

const DEFAULT_API_ORIGIN = "http://localhost:8000";
const API_ORIGIN_STORAGE_KEY = "apiOrigin";

function normalizeApiOrigin(value) {
  let parsed;
  try {
    parsed = new URL(value.trim());
  } catch {
    throw new Error("Enter a valid API base address.");
  }

  if (!["http:", "https:"].includes(parsed.protocol)) {
    throw new Error("Use an http:// or https:// API address.");
  }
  if (
    parsed.protocol !== "https:" &&
    !["localhost", "127.0.0.1"].includes(parsed.hostname)
  ) {
    throw new Error("Use HTTPS for any API server outside this device.");
  }
  if (
    parsed.username ||
    parsed.password ||
    parsed.pathname !== "/" ||
    parsed.search ||
    parsed.hash
  ) {
    throw new Error("Enter only the API base address, without credentials or a path.");
  }

  return parsed.origin;
}

async function readApiOrigin() {
  const saved = await chrome.storage.local.get(API_ORIGIN_STORAGE_KEY);
  const value = saved[API_ORIGIN_STORAGE_KEY];
  return normalizeApiOrigin(
    typeof value === "string" && value.trim()
      ? value
      : DEFAULT_API_ORIGIN,
  );
}

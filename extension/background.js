importScripts("api-config.js");

const CHECK_TIMEOUT_MS = 2500;
async function checkUrl(rawUrl) {
  const parsed = new URL(rawUrl);
  if (!["http:", "https:"].includes(parsed.protocol)) {
    return { status: "unknown" };
  }

  const apiOrigin = await readApiOrigin();
  const cookie = await chrome.cookies.get({
    url: apiOrigin,
    name: "upi_shield_session",
  });
  if (!cookie) {
    return { status: "unauthenticated" };
  }

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), CHECK_TIMEOUT_MS);
  try {
    const response = await fetch(
      `${apiOrigin}/browser/check`,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${cookie.value}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ url: parsed.href }),
        signal: controller.signal,
      },
    );
    if (!response.ok) {
      return {
        status: response.status === 401 ? "unauthenticated" : "unavailable",
      };
    }

    const result = await response.json();
    return result;
  } finally {
    clearTimeout(timeout);
  }
}

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (typeof message?.url !== "string") {
    return false;
  }

  if (message.type === "upi-shield-check-url") {
    checkUrl(message.url)
      .then(sendResponse)
      .catch(() => sendResponse({ status: "unavailable" }));
    return true;
  }

  if (message.type === "upi-shield-store-report") {
    let target;
    try {
      target = new URL(message.url);
      if (!["http:", "https:"].includes(target.protocol)) return false;
    } catch {
      return false;
    }

    const reportId = `report_${crypto.randomUUID()}`;
    chrome.storage.session
      .get(null)
      .then(async (savedReports) => {
        const expiredReports = Object.entries(savedReports)
          .filter(
            ([key, value]) =>
              key.startsWith("report_") &&
              (!value?.createdAt ||
                Date.now() - value.createdAt > 5 * 60 * 1000),
          )
          .map(([key]) => key);
        if (expiredReports.length) {
          await chrome.storage.session.remove(expiredReports);
        }
        await chrome.storage.session.set({
          [reportId]: {
            target: target.href,
            result: message.result,
            openedInNewTab: Boolean(message.openedInNewTab),
            createdAt: Date.now(),
          },
        });
      })
      .then(() => sendResponse({ reportId }))
      .catch(() => sendResponse({}));
    return true;
  }

  return false;
});

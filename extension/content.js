const pendingLinks = new WeakSet();

function findLink(target) {
  if (!(target instanceof Element)) return null;
  return target.closest("a[href]");
}

function opensSeparateTab(event, link) {
  return (
    event.button === 1 ||
    event.ctrlKey ||
    event.metaKey ||
    event.shiftKey ||
    (link.target && link.target !== "_self")
  );
}

function showNotice(message) {
  const notice = document.createElement("div");
  notice.textContent = message;
  Object.assign(notice.style, {
    position: "fixed",
    zIndex: "2147483647",
    right: "16px",
    bottom: "16px",
    maxWidth: "360px",
    padding: "14px 18px",
    borderRadius: "10px",
    background: "#172033",
    color: "#fff",
    font: "14px/1.5 system-ui, sans-serif",
    boxShadow: "0 6px 24px #0005",
  });
  document.documentElement.appendChild(notice);
  setTimeout(() => notice.remove(), 6000);
}

async function checkLinkClick(event) {
  if (
    event.defaultPrevented ||
    event.altKey ||
    (event.button !== 0 && event.button !== 1)
  ) {
    return;
  }

  const link = findLink(event.target);
  if (!link || link.hasAttribute("download") || pendingLinks.has(link)) return;

  const targetUrl = new URL(link.href, window.location.href);
  if (
    !["http:", "https:"].includes(targetUrl.protocol) ||
    targetUrl.origin === window.location.origin
  ) {
    return;
  }

  const opensNewTab = opensSeparateTab(event, link);
  const newTab = opensNewTab ? window.open("about:blank", "_blank") : null;
  if (newTab) newTab.opener = null;

  event.preventDefault();
  event.stopImmediatePropagation();
  pendingLinks.add(link);

  let result;
  try {
    result = await chrome.runtime.sendMessage({
      type: "upi-shield-check-url",
      url: targetUrl.href,
    });
  } catch {
    result = { status: "unavailable" };
  }

  const storedReport = await chrome.runtime.sendMessage({
    type: "upi-shield-store-report",
    url: targetUrl.href,
    result,
    openedInNewTab: Boolean(newTab),
  }).catch(() => null);

  if (!storedReport?.reportId) {
    showNotice("UPI Shield could not display a link report. The link was not checked.");
    if (newTab) newTab.location.assign(targetUrl.href);
    else window.location.assign(targetUrl.href);
    return;
  }

  const reportUrl = new URL(chrome.runtime.getURL("warning.html"));
  reportUrl.searchParams.set("report", storedReport.reportId);
  if (newTab) newTab.location.assign(reportUrl.href);
  else window.location.assign(reportUrl.href);
}

document.addEventListener(
  "click",
  async (event) => {
    if (event.button !== 0) return;
    await checkLinkClick(event);
  },
  true,
);

document.addEventListener(
  "auxclick",
  async (event) => {
    if (event.button === 1) await checkLinkClick(event);
  },
  true,
);

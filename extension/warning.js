const reportId = new URLSearchParams(window.location.search).get("report");
let reportTarget = "";
let openedInNewTab = false;

function showUnavailable(status) {
  const heading = document.getElementById("heading");
  if (status === "unauthenticated") {
    heading.textContent = "Sign in to check this link";
    document.getElementById("reason").textContent =
      "Open UPI Shield and sign in, then try this link again. This destination has not been checked.";
  } else {
    heading.textContent = "Could not check this link";
    document.getElementById("reason").textContent =
      "The UPI Shield service is unavailable. This destination has not been checked.";
  }
  document.body.dataset.risk = "unknown";
  document.getElementById("summary").textContent = "No risk result is available.";
}

async function loadReport() {
  if (!reportId) {
    showUnavailable("unavailable");
    return;
  }

  const savedReports = await chrome.storage.session.get(reportId);
  const savedReport = savedReports[reportId];
  await chrome.storage.session.remove(reportId);

  if (!savedReport || Date.now() - savedReport.createdAt > 5 * 60 * 1000) {
    showUnavailable("unavailable");
    return;
  }

  reportTarget = savedReport.target;
  openedInNewTab = Boolean(savedReport.openedInNewTab);
  const result = savedReport.result || {};
  const report = result.report || {};
  const riskScore = Number(report.risk_score ?? result.score);
  const hasScore = Number.isFinite(riskScore);
  const riskPercent = hasScore
    ? Math.max(0, Math.min(100, Math.round(riskScore * 100)))
    : null;
  const riskLevel = report.risk_level || result.risk_level || "unknown";

  document.getElementById("target").textContent =
    reportTarget || "Destination unavailable";
  document.getElementById("reason").textContent =
    result.reason || report.scope || "";

  if (result.status === "blocked") {
    document.body.dataset.risk = riskLevel;
    document.getElementById("heading").textContent =
      result.verdict === "phishing"
        ? "High-risk link detected"
        : "Risk indicators detected";
    document.getElementById("summary").textContent =
      `${result.verdict || "Suspicious"} · UPI Shield found a known or heuristic risk signal.`;
  } else if (result.status === "unknown") {
    document.body.dataset.risk = "low";
    document.getElementById("heading").textContent = "No known threat match";
    document.getElementById("summary").textContent =
      "This limited check found no strong URL risk signals. That does not prove the link is safe.";
  } else {
    showUnavailable(result.status);
  }

  if (hasScore && (result.status === "blocked" || result.status === "unknown")) {
    const riskReport = document.getElementById("risk-report");
    riskReport.hidden = false;
    document.getElementById("risk-value").textContent =
      `${riskPercent} / 100`;
    const meter = document.getElementById("risk-meter");
    meter.setAttribute("aria-valuenow", String(riskPercent));
    document.getElementById("risk-fill").style.width = `${riskPercent}%`;
  }

  const signals = Array.isArray(report.signals) ? report.signals : [];
  const signalList = document.getElementById("signals");
  signals.forEach((signal) => {
    if (typeof signal !== "string" || !signal.trim()) return;
    const item = document.createElement("li");
    item.textContent = signal;
    signalList.appendChild(item);
  });
}

document.getElementById("back").addEventListener("click", () => {
  if (openedInNewTab) window.close();
  else if (history.length > 1) history.back();
  else window.close();
});

document.getElementById("continue").addEventListener("click", () => {
  if (!reportTarget) return;
  try {
    const parsed = new URL(reportTarget);
    if (["http:", "https:"].includes(parsed.protocol)) {
      window.location.assign(parsed.href);
    }
  } catch {
    document.getElementById("reason").textContent =
      "The destination is invalid and could not be opened.";
  }
});

loadReport().catch(() => showUnavailable("unavailable"));

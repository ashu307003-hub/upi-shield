import Link from "next/link";
import { FormEvent, useEffect, useMemo, useState } from "react";
import { verdictLabel } from "../lib/presentation";
import { detectionsApi } from "../lib/api/detections";
import { ApiError } from "../lib/api/client";
import { systemApi } from "../lib/api/system";
import { SkeletonTable } from "../components/SkeletonTable";
import { PaymentScreenshotChecker } from "../components/PaymentScreenshotChecker";
import { AndroidAppCallout } from "../components/AndroidAppCallout";

type Detection = {
  id: number;
  url: string;
  brand?: string;
  score: number;
  verdict: string;
  behavioral?: Record<string, any>;
  evidence?: Record<string, any>;
  screenshot: string;
  dom: string;
  created_at?: string;
};

type Health = {
  status: string;
  database_dialect?: string;
  services?: Record<string, boolean>;
};

type ReportSection =
  | "all"
  | "summary"
  | "checks"
  | "brands"
  | "evaluation";

function isReportSection(value: string): value is ReportSection {
  return [
    "all",
    "summary",
    "checks",
    "brands",
    "evaluation",
  ].includes(value);
}

export default function Home() {
  const [detections, setDetections] = useState<Detection[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const [query, setQuery] = useState("");
  const [verdictFilter, setVerdictFilter] = useState("all");
  const [health, setHealth] = useState<Health | null>(null);
  const [healthError, setHealthError] = useState(false);

  const [url, setUrl] = useState("");
  const [captureLoading, setCaptureLoading] = useState(false);
  const [captureMessage, setCaptureMessage] = useState("");

  const [analysisFile, setAnalysisFile] = useState<File | null>(null);
  const [analysisLoading, setAnalysisLoading] = useState(false);
  const [analysisMessage, setAnalysisMessage] = useState("");
  const [evaluation, setEvaluation] = useState<any | null>(null);
  const [evaluationLoading, setEvaluationLoading] = useState(false);
  const [evaluationError, setEvaluationError] = useState("");
  const [reportSection, setReportSection] = useState<ReportSection>("all");
  const [reportLoading, setReportLoading] = useState(false);
  const [reportMessage, setReportMessage] = useState<{
    text: string;
    kind: "success" | "error";
  } | null>(null);

  const load = () => {
    setLoading(true);
    setError("");

    detectionsApi
      .list<Detection>()
      .then(setDetections)
      .catch((requestError: unknown) => {
        setError(
          requestError instanceof ApiError
            ? requestError.message
            : "We couldn’t load your website checks. The service may be starting after inactivity; try refreshing shortly."
        );
      })
      .finally(() => setLoading(false));
  };

  async function loadEvaluation() {
    setEvaluationLoading(true);
    setEvaluationError("");

    try {
      const data = await detectionsApi.evaluation<any>();
      setEvaluation(data);
    } catch (requestError: unknown) {
      setEvaluationError(
        requestError instanceof Error
          ? requestError.message
          : "We couldn’t load the test results. Please try again."
      );
    } finally {
      setEvaluationLoading(false);
    }
  }

  useEffect(() => {
    load();

    systemApi
      .health<Health>()
      .then((result) => {
        setHealth(result);
        setHealthError(false);
      })
      .catch(() => {
        setHealth(null);
        setHealthError(true);
      });

    loadEvaluation();
  }, []);

  const filtered = useMemo(
    () =>
      detections.filter(
        (d) =>
          (verdictFilter === "all" || d.verdict === verdictFilter) &&
          `${d.url} ${d.brand ?? ""}`
            .toLowerCase()
            .includes(query.toLowerCase())
      ),
    [detections, query, verdictFilter]
  );

  const phishing = detections.filter(
    (d) => d.verdict === "phishing"
  ).length;

  const suspicious = detections.filter(
    (d) => d.verdict === "suspicious"
  ).length;

  const benign = detections.filter(
    (d) => d.verdict === "benign"
  ).length;

  const countDisplay = (value: number) =>
    error ? "Unavailable" : loading ? "…" : value;

  /*
   * Brand intelligence
   * -------------------
   * Counts the observed brands and keeps the top five.
   */
  const brandStats = useMemo(() => {
    const counts: Record<string, number> = {};

    detections.forEach((d) => {
      const brand = d.brand?.trim().toLowerCase() || "unidentified";
      counts[brand] = (counts[brand] || 0) + 1;
    });

    return Object.entries(counts)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 5);
  }, [detections]);

  /*
   * Recent detection activity
   * -------------------------
   * Shows the seven most recent observations.
   */
  const recentTrend = useMemo(() => {
    return [...detections]
      .sort((a, b) => {
        const aTime = a.created_at
          ? new Date(a.created_at).getTime()
          : 0;

        const bTime = b.created_at
          ? new Date(b.created_at).getTime()
          : 0;

        return aTime - bTime;
      })
      .slice(-7);
  }, [detections]);

  /*
   * Average risk
   */
  const averageRisk = useMemo(() => {
    if (!detections.length) return 0;

    return (
      detections.reduce(
        (sum, detection) => sum + Number(detection.score || 0),
        0
      ) / detections.length
    );
  }, [detections]);

  async function capture(e: FormEvent) {
    e.preventDefault();

    setCaptureLoading(true);
    setCaptureMessage("");

    try {
      const p = await detectionsApi.capture<Detection>({
        url,
      });

      setCaptureMessage(
        `Check complete: ${verdictLabel(p.verdict)} · risk score ${(
          Number(p.score) * 100
        ).toFixed(0)} / 100 · check #${p.id}. This risk result does not verify that the website is genuine.`
      );

      setUrl("");
      load();
    } catch (e) {
      setCaptureMessage(
        e instanceof Error
          ? e.message
          : "We couldn’t check this website. Please try again."
      );
    } finally {
      setCaptureLoading(false);
    }
  }

  async function analyze(e: FormEvent) {
    e.preventDefault();

    if (!analysisFile) {
      setAnalysisMessage("Choose a screenshot first.");
      return;
    }

    setAnalysisLoading(true);
    setAnalysisMessage("");

    const form = new FormData();

    form.append("screenshot", analysisFile);

    try {
      const p = await detectionsApi.analyzeScreenshot<Detection>(form);

      setAnalysisMessage(
        `Screenshot checked: ${verdictLabel(p.verdict)} · risk score ${(
          Number(p.score) * 100
        ).toFixed(0)} / 100 · check #${p.id}. A screenshot cannot prove the live website is genuine.`
      );

      load();
    } catch (e) {
      setAnalysisMessage(
        e instanceof Error
          ? e.message
          : "We couldn’t check this screenshot. Please try again."
      );
    } finally {
      setAnalysisLoading(false);
    }
  }

  async function inspectApk(e: FormEvent) {
    e.preventDefault();

    const input = document.getElementById(
      "apk-upload"
    ) as HTMLInputElement | null;

    if (!input?.files?.[0]) {
      setAnalysisMessage("Choose an Android app file first.");
      return;
    }

    const form = new FormData();
    form.append("apk", input.files[0]);

    try {
      const p = await detectionsApi.inspectApp<{
        filename: string;
        dex_files: number;
        native_libraries: number;
        package_name: string | null;
        authenticity_status: "verified_match" | "unknown";
        signature_verification: "verified" | "failed" | "not_performed";
        publisher_verification: "verified" | "unknown";
        reference_match: boolean;
        reference_app_name: string | null;
        verification_limitations: string[];
      }>(form);

      const verificationSummary = p.reference_match
        ? `Trusted reference match: ${p.reference_app_name} (${p.package_name}).`
        : `No trusted app match was confirmed. Signature check: ${p.signature_verification}.`;
      setAnalysisMessage(
        `App file structure checked: ${p.filename} (${p.dex_files} code files, ${p.native_libraries} native libraries). ${verificationSummary} ${p.verification_limitations.join(" ")}`
      );
    } catch (e) {
      setAnalysisMessage(
        e instanceof Error
          ? e.message
          : "We couldn’t check this app file. Please try again."
      );
    }
  }

  async function downloadReport() {
    setReportLoading(true);
    setReportMessage(null);

    try {
      const { blob: report, contentType } =
        await detectionsApi.report(reportSection);
      if (!contentType?.includes("application/pdf")) {
        throw new Error("We couldn’t create that report. Please try again.");
      }

      if (!report.size) {
        throw new Error("The report is empty. Please try again.");
      }

      const downloadUrl = window.URL.createObjectURL(report);
      const link = document.createElement("a");
      link.href = downloadUrl;
      link.download = `upi-shield-${reportSection}-${new Date()
        .toISOString()
        .slice(0, 10)}.pdf`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.setTimeout(() => window.URL.revokeObjectURL(downloadUrl), 1000);

      setReportMessage({
        text: "Your report has been downloaded.",
        kind: "success",
      });
    } catch (error: unknown) {
      const message =
        error instanceof ApiError && error.status === 401
          ? "Please sign in again to download a report."
          : error instanceof ApiError && error.status === 503
            ? "Test results are not available right now."
            : error instanceof Error && error.name === "TypeError"
              ? "We couldn’t connect to create the report. Check your connection and try again."
              : error instanceof Error
                ? error.message
                : "We couldn’t create that report. Please try again.";
      setReportMessage({ text: message, kind: "error" });
    } finally {
      setReportLoading(false);
    }
  }

  return (
    <>
      {/* ================================
          PAGE HEADER
          ================================ */}

      <header className="page-header">
        <div>
          <div className="eyebrow">
            WEBSITE CHECKS
          </div>

          <h1>Check a website</h1>

          <p>
            Check a website or app file for warning signs. We’ll show you what
            we found and why it may need attention.
          </p>
        </div>

        <div className="header-actions">
          <button
            className="button"
            onClick={load}
            disabled={loading}
          >
            {loading ? "Loading checks…" : "Refresh checks"}
          </button>

          <Link href="/providers" className="button">
            Provider references
          </Link>
        </div>
      </header>

      {error && (
        <div className="error-box" role="alert">
          {error}
        </div>
      )}

      <AndroidAppCallout compact />

      <div className="report-actions">
        <label className="report-select" htmlFor="report-section">
          <span>Download a report</span>
          <select
            className="select"
            id="report-section"
            value={reportSection}
            onChange={(event) => {
              const section = event.target.value;
              if (isReportSection(section)) setReportSection(section);
            }}
          >
            <option value="all">Everything</option>
            <option value="summary">Overview</option>
            <option value="checks">Website checks</option>
            <option value="brands">Brand results</option>
            <option value="evaluation">Test results</option>
          </select>
        </label>
        <button
          className="button primary"
          disabled={reportLoading}
          onClick={downloadReport}
        >
          {reportLoading
            ? "Preparing report…"
            : reportSection === "all"
              ? "Download full report"
              : "Download section report"}
        </button>
        <p className="report-hint">
          For one website, open its check result to download its detailed report.
        </p>
        {reportMessage && (
          <p
            className={`report-message ${reportMessage.kind}`}
            role={reportMessage.kind === "error" ? "alert" : "status"}
          >
            {reportMessage.text}
          </p>
        )}
      </div>

      {/* ================================
          TOP STATISTICS
          ================================ */}

      <section className="stats-grid">
        <div className="stat-card">
          <div className="stat-label">
            WEBSITES CHECKED
          </div>

          <div className="stat-value">
            {countDisplay(detections.length)}
          </div>

          <div className="stat-note">
            Saved checks
          </div>
        </div>

        <div className="stat-card">
          <div className="stat-label">
            LIKELY SCAMS
          </div>

          <div className="stat-value">
            {countDisplay(phishing)}
          </div>

          <div className="stat-note warning">
            May be pretending to be a trusted service
          </div>
        </div>

        <div className="stat-card">
          <div className="stat-label">
            NEEDS A CLOSER LOOK
          </div>

          <div className="stat-value">
            {countDisplay(suspicious)}
          </div>

          <div className="stat-note warning">
            Some warning signs found
          </div>
        </div>

        <div className="stat-card">
          <div className="stat-label">
            SYSTEM STATUS
          </div>

          <div
            className="stat-value"
            style={{
              color: healthError
                ? "var(--red)"
                : health?.status === "degraded"
                  ? "var(--amber)"
                  : "var(--green)",
              fontSize: 20,
            }}
          >
            {healthError
              ? "Unavailable"
              : health?.status === "ok"
              ? "Online"
              : health?.status === "degraded"
                ? "Partly available"
                : "Checking"}
          </div>

          <div className="stat-note">
            {healthError
              ? "The service may be starting after inactivity. Try again shortly."
              : (
                <>
                  Saved data{" "}
                  {health?.services?.database ? "Available" : "Unavailable"}
                </>
              )}
          </div>
        </div>
      </section>

      {/* ================================
          CHECK RESULTS
          ================================ */}

      <section className="dashboard-grid">
        <div className="panel intelligence-card">
          <div className="eyebrow">
            CHECK RESULTS
          </div>

          <h2>What we found</h2>

          <div className="metric-list">
            <div className="metric-row">
              <span>
                Likely scams
              </span>

              <strong>{countDisplay(phishing)}</strong>
            </div>

            <div className="metric-row">
              <span>
                Needs a closer look
              </span>

              <strong>{countDisplay(suspicious)}</strong>
            </div>

            <div className="metric-row">
              <span>
                No clear warning signs
              </span>

              <strong>{countDisplay(benign)}</strong>
            </div>

            <div className="metric-row">
              <span>
                Average risk score
              </span>

              <strong>
                {error
                  ? "Unavailable"
                  : loading
                    ? "…"
                    : `${(averageRisk * 100).toFixed(0)} / 100`}
              </strong>
            </div>
          </div>
        </div>

        <div className="panel intelligence-card">
          <div className="eyebrow">
            CHECK SUMMARY
          </div>

          <h2>Checks by result</h2>

          {loading || error ? (
            <div className="empty" role={error ? "status" : undefined}>
              {error
                ? "Check summary is unavailable until the service responds."
                : "Loading check summary…"}
            </div>
          ) : (
            <div className="risk-bars">
              <div className="risk-item">
                <div>
                  <span>
                    Likely a scam
                  </span>

                  <strong>{phishing}</strong>
                </div>

                <div className="risk-bar">
                  <span
                    style={{
                      width: `${detections.length
                          ? (phishing /
                            detections.length) *
                          100
                          : 0
                        }%`,
                    }}
                  />
                </div>
              </div>

              <div className="risk-item">
                <div>
                  <span>
                    Needs a closer look
                  </span>

                  <strong>{suspicious}</strong>
                </div>

                <div className="risk-bar">
                  <span
                    style={{
                      width: `${detections.length
                          ? (suspicious /
                            detections.length) *
                          100
                          : 0
                        }%`,
                    }}
                  />
                </div>
              </div>

              <div className="risk-item">
                <div>
                  <span>No clear warning signs</span>

                  <strong>{benign}</strong>
                </div>

                <div className="risk-bar">
                  <span
                    style={{
                      width: `${detections.length
                          ? (benign /
                            detections.length) *
                          100
                          : 0
                        }%`,
                    }}
                  />
                </div>
              </div>
            </div>
          )}
        </div>
      </section>

      {/* ================================
          DETECTION ACTIVITY + BRANDS
          ================================ */}

      <section className="dashboard-grid intelligence-secondary">
        <div className="panel trend-card">
          <div className="eyebrow">
            RECENT CHECKS
          </div>

          <h2>Recent check results</h2>

          <div className="trend-chart">
            {loading ? (
              <div className="empty">Loading recent checks…</div>
            ) : error ? (
              <div className="empty">Recent checks are unavailable.</div>
            ) : recentTrend.length === 0 ? (
              <div className="empty">
                No websites have been checked yet.
              </div>
            ) : (
              recentTrend.map((detection) => {
                const height = Math.max(
                  12,
                  Math.min(
                    100,
                    Number(detection.score || 0) *
                    100
                  )
                );

                return (
                  <Link
                    key={detection.id}
                    href={`/detail/${detection.id}`}
                    className={`trend-column ${detection.verdict}`}
                    title={`Check #${detection.id} · risk score ${(
                      Number(detection.score) * 100
                    ).toFixed(0)} / 100`}
                  >
                    <div
                      className="trend-bar"
                      style={{
                        height: `${height}%`,
                      }}
                    />

                    <span className="trend-score">
                      {(Number(detection.score) * 100).toFixed(0)} / 100
                    </span>

                    <small>
                      #{detection.id}
                    </small>
                  </Link>
                );
              })
            )}
          </div>

          <div className="trend-legend">
            <span>
              <i className="legend-risk phishing" />
              Likely a scam
            </span>

            <span>
              <i className="legend-risk suspicious" />
              Needs a closer look
            </span>

            <span>
              <i className="legend-risk benign" />
              No clear warning signs
            </span>
          </div>
        </div>

        <div className="panel brand-card">
          <div className="eyebrow">
            BRANDS SEEN
          </div>

          <h2>Most common brands</h2>

          {loading ? (
            <div className="empty">Loading brand data…</div>
          ) : error ? (
            <div className="empty">Brand data is unavailable.</div>
          ) : brandStats.length === 0 ? (
            <div className="empty">
              No brands found yet.
            </div>
          ) : (
            <div className="brand-list">
              {brandStats.map(
                ([brand, count]) => {
                  const percentage =
                    detections.length
                      ? (count /
                        detections.length) *
                      100
                      : 0;

                  return (
                    <div
                      className="brand-row"
                      key={brand}
                    >
                      <div className="brand-row-header">
                        <span className="brand-name">
                          {brand ===
                            "unidentified"
                            ? "Unidentified"
                            : brand.toUpperCase()}
                        </span>

                        <strong>
                          {count}
                        </strong>
                      </div>

                      <div className="brand-progress">
                        <span
                          style={{
                            width: `${percentage}%`,
                          }}
                        />
                      </div>
                    </div>
                  );
                }
              )}
            </div>
          )}
        </div>
      </section>


      <section className="panel evaluation-panel">
  <div className="evaluation-header">
    <div>
      <div className="eyebrow">TEST RESULTS</div>
      <h2>How did checks perform on this small test set?</h2>
      <p>
        Results use the small, curated test set below. They are not independent
        or representative validation and do not establish real-world accuracy.
      </p>
    </div>

    <button
      className="button"
      onClick={loadEvaluation}
      disabled={evaluationLoading}
    >
      {evaluationLoading
        ? "Evaluating…"
        : "Refresh test results"}
    </button>
  </div>

  {evaluationError ? (
    <div className="error-box" role="alert">
      {evaluationError}
    </div>
  ) : !evaluation ? (
    <div className="empty">
      Loading evaluation metrics…
    </div>
  ) : (
    <>
      <div className="evaluation-metrics">
        <div className="evaluation-metric">
          <span title="How often a warning was correct">Accurate warnings</span>
          <strong>
            {(Number(
              evaluation.metrics?.precision ?? 0
            ) * 100).toFixed(1)}%
          </strong>
        </div>

        <div className="evaluation-metric">
          <span title="How many known scam sites were found">Scams found</span>
          <strong>
            {(Number(
              evaluation.metrics?.recall ?? 0
            ) * 100).toFixed(1)}%
          </strong>
        </div>

        <div className="evaluation-metric">
          <span title="A combined measure of correct warnings and scams found">Overall score</span>
          <strong>
            {(Number(
              evaluation.metrics?.f1 ?? 0
            ) * 100).toFixed(1)}%
          </strong>
        </div>

        <div className="evaluation-metric">
          <span title="How often a safe site was flagged by mistake">False alarms</span>
          <strong>
            {(Number(
              evaluation.metrics?.false_positive_rate ?? 0
            ) * 100).toFixed(1)}%
          </strong>
        </div>

        <div className="evaluation-metric">
          <span title="How often a safe site was correctly recognized">Safe sites recognized</span>
          <strong>
            {(Number(
              evaluation.metrics?.specificity ?? 0
            ) * 100).toFixed(1)}%
          </strong>
        </div>

        <div className="evaluation-metric">
          <span title="Average time taken to check a website">Time to check</span>
          <strong>
            {Number(
              evaluation.latency?.average_ms ?? 0
            ).toFixed(1)}
            <small> ms</small>
          </strong>
        </div>
      </div>

      <div className="evaluation-bottom">
        <div className="confusion-card">
          <div className="eyebrow">
            CHECK RESULTS TABLE
          </div>

          <div className="confusion-matrix">
            <div className="matrix-label" />

            <div className="matrix-heading">
              Marked as a scam
            </div>

            <div className="matrix-heading">
              Marked as safe
            </div>

            <div className="matrix-heading">
              Known scam
            </div>

            <div className="matrix-cell positive">
              <span>Correct warning</span>
              <strong>
                {evaluation.confusion_matrix
                  ?.true_positive ?? 0}
              </strong>
            </div>

            <div className="matrix-cell negative">
              <span>Missed scam</span>
              <strong>
                {evaluation.confusion_matrix
                  ?.false_negative ?? 0}
              </strong>
            </div>

            <div className="matrix-heading">
              Known safe
            </div>

            <div className="matrix-cell warning">
              <span>False alarm</span>
              <strong>
                {evaluation.confusion_matrix
                  ?.false_positive ?? 0}
              </strong>
            </div>

            <div className="matrix-cell positive">
              <span>Correctly marked safe</span>
              <strong>
                {evaluation.confusion_matrix
                  ?.true_negative ?? 0}
              </strong>
            </div>
          </div>
        </div>

        <div className="evaluation-summary">
          <div className="eyebrow">
            TEST SET
          </div>

          <h3>Website test set</h3>

          <div className="evaluation-info">
            <div>
              <span>Websites in test</span>
              <strong>
                {evaluation.samples ?? 0}
              </strong>
            </div>

            <div>
              <span>Checked</span>
              <strong>
                {evaluation.evaluated ?? 0}
              </strong>
            </div>

            <div>
              <span>Could not check</span>
              <strong>
                {evaluation.errors_count ?? 0}
              </strong>
            </div>

            <div>
              <span>Check time range</span>
              <strong>
                {Number(
                  evaluation.latency?.minimum_ms ?? 0
                ).toFixed(1)}
                -
                {Number(
                  evaluation.latency?.maximum_ms ?? 0
                ).toFixed(1)}
                ms
              </strong>
            </div>
          </div>
        </div>
      </div>

      <div className="evaluation-note">
        <strong>Please note:</strong>{" "}
        These results come from the included test set. They are not a promise
        that every scam or safe website will be identified correctly.
      </div>
    </>
  )}
</section>

      {/* ================================
          CHECK A WEBSITE
          ================================ */}

      <section className="panel analyzer-panel">
        <div className="eyebrow">
          APPROVED WEBSITE CHECK
        </div>

        <h2>
          Check a website address
        </h2>

        <p>
          Only websites approved by your administrator can be checked. Use a
          practice website or another site you have permission to test.
        </p>

        <form
          className="analyzer-form capture-form"
          onSubmit={capture}
        >
          <label>
            Website address

            <input
              className="input"
              type="url"
              required
              placeholder="http://127.0.0.1:8765/upi-payment-simulation.html"
              value={url}
              onChange={(e) =>
                setUrl(e.target.value)
              }
            />
          </label>

          <button
            className="button primary"
            disabled={captureLoading}
          >
            {captureLoading
              ? "Checking…"
              : "Check website"}
          </button>
        </form>

        {captureMessage && (
          <div className="success-box">
            {captureMessage}
          </div>
        )}
      </section>

      {/* ================================
          SCREENSHOT ANALYSIS
          ================================ */}

      <section className="panel analyzer-panel">
        <div className="eyebrow">
          CHECK A SCREENSHOT
        </div>

        <h2>
          Check a website screenshot
        </h2>

        <p>
          Use this when you have a screenshot but can’t open the website here.
        </p>

        <form
          className="analyzer-form screenshot-upload-form"
          onSubmit={analyze}
        >
          <label>
            Screenshot

            <input
              id="screenshot-upload"
              className="input file-input"
              type="file"
              accept="image/png,image/jpeg,image/webp"
              onChange={(e) =>
                setAnalysisFile(
                  e.target.files?.[0] ?? null
                )
              }
            />
          </label>

          <button
            className="button primary"
            disabled={analysisLoading}
          >
            {analysisLoading
              ? "Analyzing…"
              : "Check screenshot"}
          </button>
        </form>

        {analysisMessage && (
          <div className="success-box">
            {analysisMessage}
          </div>
        )}
      </section>

      <PaymentScreenshotChecker />

      {/* ================================
          APK INTELLIGENCE
          ================================ */}

      <section className="panel analyzer-panel">
        <div className="eyebrow">
          CHECK AN ANDROID APP FILE
        </div>

        <h2>
          Check an Android app file (.apk)
        </h2>

        <p>
          When Android SDK Build Tools and Java are available, we verify the APK
          signature and compare its package and signer with curated references.
          A reference match does not prove the app is safe. We do not analyze
          permissions, scan for malware, or run the app.
        </p>

        <form
          className="analyzer-form"
          onSubmit={inspectApk}
        >
          <label>
            Android app file (.apk)

            <input
              id="apk-upload"
              className="input file-input"
              type="file"
              accept=".apk"
            />
          </label>

          <div />
          <div />

          <button className="button primary">
            Check app file
          </button>
        </form>
      </section>

      {/* ================================
          RECENT DETECTIONS
          ================================ */}

      <section className="toolbar">
        <div>
          <h2>Recent website checks</h2>

          <span className="stat-label">
            {filtered.length} checks
          </span>
          <p className="profile-muted">
            A higher risk score means more warning signs were found. It is not
            proof that a website is a scam, and a low score does not verify
            that a website is genuine.
          </p>
        </div>

        <div className="filters">
          <input
            className="input"
            placeholder="Search website or brand…"
            value={query}
            onChange={(e) =>
              setQuery(e.target.value)
            }
          />

          <select
            className="select"
            value={verdictFilter}
            onChange={(e) =>
              setVerdictFilter(
                e.target.value
              )
            }
          >
            <option value="all">
              All results
            </option>

            <option value="phishing">
              Likely a scam
            </option>

            <option value="suspicious">
              Needs a closer look
            </option>

            <option value="benign">
              No clear warning signs
            </option>
          </select>
        </div>
      </section>

      <section className="panel table-wrap">
        {loading ? (
          <SkeletonTable label="Loading website checks" columns={5} />
        ) : error ? (
          <div className="error-box">
            Saved checks are unavailable.
          </div>
        ) : filtered.length === 0 ? (
          <div className="empty">
            No website checks yet. Check a website or screenshot above to get started.
          </div>
        ) : (
          <table className="data-table">
            <thead>
              <tr>
                <th>WEBSITE</th>
                <th>BRAND</th>
                <th>RISK SCORE / 100</th>
                <th>RESULT</th>
                <th>DETAILS</th>
              </tr>
            </thead>

            <tbody>
              {filtered.map((d) => (
                <tr key={d.id}>
                  <td className="url-cell">
                    <Link
                      href={`/detail/${d.id}`}
                    >
                      {d.url || "Screenshot-only upload"}
                    </Link>

                    <small>
                      {d.created_at
                        ? new Date(
                          d.created_at
                        ).toLocaleString()
                        : ""}
                    </small>
                  </td>

                  <td>
                    {d.brand ??
                      "Unidentified"}
                  </td>

                  <td className="score">
                    {(Number(d.score) * 100).toFixed(0)} / 100
                  </td>

                  <td>
                    <span
                      className={`badge ${d.verdict}`}
                    >
                      {verdictLabel(d.verdict)}
                    </span>
                  </td>

                  <td>
                    <Link
                      href={`/detail/${d.id}`}
                      className="stat-label"
                    >
                      See details
                    </Link>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </>
  );
}
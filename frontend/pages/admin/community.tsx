import Head from "next/head";
import Link from "next/link";
import { FormEvent, useCallback, useEffect, useState } from "react";
import { useAuth } from "../../lib/auth-context";
import { ApiError } from "../../lib/api/client";
import {
  CommunitySubmission,
  communityApi,
} from "../../lib/api/community";

function messageFor(error: unknown) {
  return error instanceof ApiError
    ? error.message
    : error instanceof Error
      ? error.message
      : "The request could not be completed. Please try again.";
}

function formatDate(value: string | null) {
  return value
    ? new Intl.DateTimeFormat(undefined, {
        dateStyle: "medium",
        timeStyle: "short",
      }).format(new Date(value))
    : "Not available";
}

export default function AdminCommunityPage() {
  const { isAdmin } = useAuth();
  const [items, setItems] = useState<CommunitySubmission[]>([]);
  const [publicText, setPublicText] = useState<Record<number, string>>({});
  const [evidenceUrls, setEvidenceUrls] = useState<Record<number, string>>({});
  const [loading, setLoading] = useState(true);
  const [busyId, setBusyId] = useState<number | null>(null);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [alertTitle, setAlertTitle] = useState("");
  const [alertSummary, setAlertSummary] = useState("");
  const [sourceName, setSourceName] = useState("");
  const [sourceUrl, setSourceUrl] = useState("");
  const [alertLoading, setAlertLoading] = useState(false);

  const loadSubmissions = useCallback(async () => {
    setError("");
    setLoading(true);
    try {
      const { items: pending } = await communityApi.adminSubmissions();
      setItems(pending);
      setPublicText((previous) => {
        const next = { ...previous };
        for (const item of pending) {
          if (!(item.id in next)) next[item.id] = item.message;
        }
        return next;
      });
    } catch (loadError: unknown) {
      setError(messageFor(loadError));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (isAdmin) void loadSubmissions();
  }, [isAdmin, loadSubmissions]);

  useEffect(
    () => () => {
      Object.values(evidenceUrls).forEach((url) => URL.revokeObjectURL(url));
    },
    [evidenceUrls],
  );

  async function review(
    item: CommunitySubmission,
    status: "reviewed" | "published" | "rejected",
  ) {
    setError("");
    setNotice("");
    setBusyId(item.id);
    try {
      const response = await communityApi.reviewSubmission(item.id, {
        status,
        ...(status === "published"
          ? { public_text: publicText[item.id]?.trim() }
          : {}),
      });
      setNotice(response.message);
      await loadSubmissions();
    } catch (reviewError: unknown) {
      setError(messageFor(reviewError));
    } finally {
      setBusyId(null);
    }
  }

  async function viewEvidence(id: number) {
    setError("");
    try {
      const { blob } = await communityApi.evidence(id);
      setEvidenceUrls((current) => {
        if (current[id]) URL.revokeObjectURL(current[id]);
        return { ...current, [id]: URL.createObjectURL(blob) };
      });
    } catch (evidenceError: unknown) {
      setError(messageFor(evidenceError));
    }
  }

  async function publishAlert(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    setNotice("");
    setAlertLoading(true);
    try {
      const result = await communityApi.publishAlert({
        title: alertTitle,
        summary: alertSummary,
        source_name: sourceName,
        source_url: sourceUrl,
      });
      setNotice(result.message);
      setAlertTitle("");
      setAlertSummary("");
      setSourceName("");
      setSourceUrl("");
    } catch (publishError: unknown) {
      setError(messageFor(publishError));
    } finally {
      setAlertLoading(false);
    }
  }

  if (!isAdmin) {
    return (
      <section className="admin-access-denied">
        <div className="eyebrow">ADMIN AREA</div>
        <h1>You can’t open this page</h1>
        <p>This review queue is only available to approved admin accounts.</p>
        <Link href="/" className="button primary">
          Back to website checks
        </Link>
      </section>
    );
  }

  return (
    <>
      <Head>
        <title>Community moderation · UPI Shield</title>
      </Head>
      <div className="admin-page">
        <header className="page-header">
          <div>
            <div className="eyebrow">ADMIN AREA</div>
            <h1>Community moderation</h1>
            <p>
              Keep reports private. Publish community feedback only with
              permission, and publish scam advisories only with a checked
              source.
            </p>
          </div>
          <button
            type="button"
            className="button"
            onClick={() => void loadSubmissions()}
            disabled={loading}
          >
            Refresh queue
          </button>
        </header>

        {error && <div className="login-error" role="alert">{error}</div>}
        {notice && <div className="community-success" role="status">{notice}</div>}

        <section className="community-showcase">
          <div className="admin-section-heading">
            <div>
              <div className="eyebrow">PRIVATE REVIEW</div>
              <h2>Pending submissions</h2>
            </div>
            <span className="admin-count">{items.length} pending</span>
          </div>
          {loading && <p className="community-intro">Loading private queue…</p>}
          {!loading && items.length === 0 && (
            <div className="panel admin-empty-cell">No pending submissions.</div>
          )}
          {items.map((item) => (
            <article className="panel moderation-card" key={item.id}>
              <div className="admin-section-heading">
                <div>
                  <div className="eyebrow">
                    {item.kind === "scam_report" ? "PRIVATE SCAM REPORT" : "FEEDBACK"}
                  </div>
                  <h3>{item.title || `${item.context} feedback`}</h3>
                </div>
                <span className="admin-count">{formatDate(item.created_at)}</span>
              </div>
              <p className="moderation-message">{item.message}</p>
              <dl className="moderation-meta">
                <div><dt>Submitter</dt><dd>{item.name || "Not provided"}</dd></div>
                <div><dt>Contact</dt><dd>{item.email || "Not provided"}</dd></div>
                {item.website_url && (
                  <div>
                    <dt>Website</dt>
                    <dd>
                      <a href={item.website_url} target="_blank" rel="noreferrer">
                        {item.website_url}
                      </a>
                    </dd>
                  </div>
                )}
                {item.kind === "feedback" && (
                  <div>
                    <dt>Showcase permission</dt>
                    <dd>{item.showcase_consent ? "Granted" : "Not granted"}</dd>
                  </div>
                )}
              </dl>
              {item.has_evidence && (
                <div className="moderation-evidence">
                  {evidenceUrls[item.id] ? (
                    <img
                      src={evidenceUrls[item.id]}
                      alt={`Private evidence for report ${item.id}`}
                      className="moderation-image"
                    />
                  ) : (
                    <button
                      type="button"
                      className="button"
                      onClick={() => void viewEvidence(item.id)}
                    >
                      View private evidence
                    </button>
                  )}
                  <p className="community-intro">
                    Evidence is private. Do not copy it into a public alert.
                  </p>
                </div>
              )}
              {item.kind === "feedback" && item.showcase_consent && (
                <label className="moderation-public-text">
                  Moderator-edited public text
                  <textarea
                    className="input community-textarea"
                    maxLength={1200}
                    value={publicText[item.id] ?? ""}
                    onChange={(event) =>
                      setPublicText((current) => ({
                        ...current,
                        [item.id]: event.target.value,
                      }))
                    }
                  />
                </label>
              )}
              <div className="moderation-actions">
                {item.kind === "feedback" && item.showcase_consent && (
                  <button
                    type="button"
                    className="button primary"
                    disabled={busyId === item.id || !publicText[item.id]?.trim()}
                    onClick={() => void review(item, "published")}
                  >
                    Approve for showcase
                  </button>
                )}
                <button
                  type="button"
                  className="button"
                  disabled={busyId === item.id}
                  onClick={() => void review(item, "reviewed")}
                >
                  Mark reviewed
                </button>
                <button
                  type="button"
                  className="button"
                  disabled={busyId === item.id}
                  onClick={() => void review(item, "rejected")}
                >
                  Reject
                </button>
              </div>
            </article>
          ))}
        </section>

        <section className="panel community-panel">
          <div className="eyebrow">SOURCE-VERIFIED ADVISORY</div>
          <h2>Publish an alert</h2>
          <p className="community-intro">
            Confirm the source yourself before publishing. The alert is public
            immediately and an email update is queued for confirmed subscribers.
          </p>
          <form className="community-form" onSubmit={publishAlert}>
            <label>
              Alert title
              <input
                className="input"
                minLength={8}
                maxLength={160}
                required
                value={alertTitle}
                onChange={(event) => setAlertTitle(event.target.value)}
              />
            </label>
            <label>
              Summary
              <textarea
                className="input community-textarea"
                minLength={20}
                maxLength={2000}
                required
                value={alertSummary}
                onChange={(event) => setAlertSummary(event.target.value)}
              />
            </label>
            <label>
              Source name
              <input
                className="input"
                minLength={2}
                maxLength={120}
                required
                value={sourceName}
                onChange={(event) => setSourceName(event.target.value)}
              />
            </label>
            <label>
              Source URL (HTTPS only)
              <input
                className="input"
                type="url"
                pattern="https://.*"
                required
                value={sourceUrl}
                onChange={(event) => setSourceUrl(event.target.value)}
              />
            </label>
            <button className="button primary" disabled={alertLoading}>
              {alertLoading ? "Publishing…" : "Publish verified alert"}
            </button>
          </form>
        </section>
      </div>
    </>
  );
}

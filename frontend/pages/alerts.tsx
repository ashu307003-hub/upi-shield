import Head from "next/head";
import Link from "next/link";
import { FormEvent, useEffect, useState } from "react";
import { ApiError } from "../lib/api/client";
import { ScamAlert, ScamNewsItem, communityApi } from "../lib/api/community";

function messageFor(error: unknown) {
  return error instanceof ApiError
    ? error.message
    : error instanceof Error
      ? error.message
      : "The request could not be completed. Please try again.";
}

export default function AlertsPage() {
  const [alerts, setAlerts] = useState<ScamAlert[]>([]);
  const [news, setNews] = useState<ScamNewsItem[]>([]);
  const [newsUpdatedAt, setNewsUpdatedAt] = useState<string | null>(null);
  const [newsFailedSources, setNewsFailedSources] = useState<string[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState("");
  const [newsError, setNewsError] = useState("");
  const [email, setEmail] = useState("");
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    let active = true;
    Promise.allSettled([communityApi.alerts(), communityApi.news()])
      .then(([alertsResult, newsResult]) => {
        if (!active) return;
        if (alertsResult.status === "fulfilled") {
          setAlerts(alertsResult.value.items);
        } else {
          setLoadError(messageFor(alertsResult.reason));
        }
        if (newsResult.status === "fulfilled") {
          setNews(newsResult.value.items);
          setNewsUpdatedAt(newsResult.value.last_checked_at);
          setNewsFailedSources(newsResult.value.failed_sources);
        } else {
          setNewsError(messageFor(newsResult.reason));
        }
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  async function subscribe(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    setNotice("");
    setSubmitting(true);
    try {
      const result = await communityApi.subscribe(email);
      setNotice(result.message);
      setEmail("");
    } catch (subscriptionError: unknown) {
      setError(messageFor(subscriptionError));
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <>
      <Head>
        <title>Verified UPI scam advisories · UPI Shield</title>
        <meta
          name="description"
          content="Review source-linked UPI scam advisories and subscribe for updates when moderators verify new information."
        />
      </Head>
      <main className="guide-page community-page">
        <header className="guide-header">
          <div className="eyebrow">SCAM ADVISORIES</div>
          <h1>UPI safety updates, with sources</h1>
          <p>
            News reports are collected from source feeds twice daily and are
            labeled unverified. Separate moderator-reviewed advisories are
            published only after checking an attributable source. Neither list
            is complete or proof that a payment request is safe.
          </p>
        </header>

        <section className="panel community-panel">
          <h2>Get email updates</h2>
          <p className="community-intro">
            Confirm your email to receive a digest when new source-linked
            reports are found during the 6 AM and 6 PM India-time checks. Empty
            digests are not sent, and reports are labeled unverified until
            independently confirmed.
          </p>
          <form className="community-subscribe" onSubmit={subscribe}>
            <label>
              Email address
              <input
                className="input"
                type="email"
                autoComplete="email"
                maxLength={254}
                required
                value={email}
                onChange={(event) => setEmail(event.target.value)}
              />
            </label>
            {error && <p className="community-error" role="alert">{error}</p>}
            {notice && <p className="community-success" role="status">{notice}</p>}
            <button className="button primary" disabled={submitting}>
              {submitting ? "Sending…" : "Subscribe"}
            </button>
          </form>
          <p className="community-intro">
            You must confirm by email. Each digest includes an unsubscribe
            link.
          </p>
        </section>

        <section className="community-showcase" aria-label="Source-linked news">
          <div className="eyebrow">SOURCE-LINKED NEWS · UNVERIFIED</div>
          <h2>Latest UPI safety news</h2>
          <p className="community-intro">
            These headlines are collected from listed sources. UPI Shield has
            not independently verified each report; a headline is not proof
            that a particular person or payment request is fraudulent.
            {newsUpdatedAt
              ? ` Last feed refresh: ${new Date(newsUpdatedAt).toLocaleString("en-IN", { timeZone: "Asia/Kolkata" })} IST.`
              : ""}
          </p>
          {newsError && (
            <p className="community-error" role="alert">
              Could not load the source-linked news feed: {newsError}
            </p>
          )}
          {newsFailedSources.length > 0 && (
            <p className="community-error" role="status">
              Some sources could not be refreshed, so this feed may be
              incomplete. Unavailable sources: {newsFailedSources.join(", ")}.
            </p>
          )}
          {!loading && !newsError && news.length === 0 && (
            <div className="panel">
              <h3>
                {newsUpdatedAt
                  ? "No matching updates in the latest feed refresh"
                  : "No scheduled news check has completed yet"}
              </h3>
              <p className="community-intro">
                {newsUpdatedAt
                  ? "The feed is checked twice daily. This does not mean there are no scams; check official sources and your bank for urgent matters."
                  : "News reports will appear here after a source check completes. This does not mean there are no scams; check official sources and your bank for urgent matters."}
              </p>
            </div>
          )}
          {news.map((item) => (
            <article
              className="panel community-news-card"
              key={item.id}
            >
              {item.image_url ? (
                <img
                  className="community-news-image"
                  src={item.image_url}
                  alt=""
                  loading="lazy"
                  referrerPolicy="no-referrer"
                />
              ) : (
                <div
                  className="community-news-art"
                  role="img"
                  aria-label="UPI Shield news illustration"
                >
                  <span aria-hidden="true">U</span>
                  <span>PAYMENT SAFETY UPDATE</span>
                </div>
              )}
              <div className="community-news-copy">
                <span className="community-news-status">UNVERIFIED REPORT</span>
                <h3>{item.title}</h3>
                <p className="community-intro">
                  Source: {item.source_name}
                  {item.published_at
                    ? ` · ${new Date(item.published_at).toLocaleDateString("en-IN", { timeZone: "Asia/Kolkata" })}`
                    : ""}
                </p>
                <a href={item.source_url} target="_blank" rel="noreferrer">
                  Read the original report
                </a>
              </div>
            </article>
          ))}
        </section>

        <section className="community-showcase" aria-label="Published advisories">
          <div className="eyebrow">MODERATOR-VERIFIED SOURCES</div>
          <h2>Latest advisories</h2>
          {loading && <p className="community-intro">Loading advisories…</p>}
          {loadError && <p className="community-error" role="alert">{loadError}</p>}
          {!loading && !loadError && alerts.length === 0 && (
            <div className="panel">
              <h3>No advisories have been published yet</h3>
              <p className="community-intro">
                We won’t invent current scam reports or publish unverified
                allegations. For urgent help, use official reporting channels.
              </p>
            </div>
          )}
          {alerts.map((alert) => (
            <article
              className="panel community-alert"
              id={`alert-${alert.id}`}
              key={alert.id}
            >
              <div className="eyebrow">
                {alert.published_at
                  ? new Date(alert.published_at).toLocaleDateString()
                  : "SOURCE-VERIFIED UPDATE"}
              </div>
              <h3>{alert.title}</h3>
              <p>{alert.summary}</p>
              <a href={alert.source_url} target="_blank" rel="noreferrer">
                Source: {alert.source_name}
              </a>
            </article>
          ))}
        </section>

        <section className="panel community-panel">
          <div className="eyebrow">OFFICIAL HELP</div>
          <h2>Report suspected fraud through official channels</h2>
          <ul className="official-source-list">
            <li>
              <a href="https://cybercrime.gov.in/" target="_blank" rel="noreferrer">
                National Cyber Crime Reporting Portal
              </a>
            </li>
            <li>
              <a href="https://www.npci.org.in/" target="_blank" rel="noreferrer">
                National Payments Corporation of India
              </a>
            </li>
            <li>
              <a href="https://www.cert-in.org.in/" target="_blank" rel="noreferrer">
                CERT-In advisories
              </a>
            </li>
          </ul>
          <p className="community-intro">
            For a suspected fraud, contact your bank and use the official
            reporting service promptly. UPI Shield is not an emergency
            response or payment dispute service.
          </p>
          <Link className="button" href="/community">
            Submit a report for review
          </Link>
        </section>
      </main>
    </>
  );
}

import Head from "next/head";
import Link from "next/link";
import { FormEvent, useEffect, useState } from "react";
import { ApiError } from "../lib/api/client";
import { ScamAlert, communityApi } from "../lib/api/community";

function messageFor(error: unknown) {
  return error instanceof ApiError
    ? error.message
    : error instanceof Error
      ? error.message
      : "The request could not be completed. Please try again.";
}

export default function AlertsPage() {
  const [alerts, setAlerts] = useState<ScamAlert[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState("");
  const [email, setEmail] = useState("");
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    let active = true;
    communityApi
      .alerts()
      .then(({ items }) => {
        if (active) setAlerts(items);
      })
      .catch((loadFailure: unknown) => {
        if (active) setLoadError(messageFor(loadFailure));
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
            We publish an alert only after a moderator checks an attributable
            source. This feed is not a complete or real-time list of scams.
            No alert does not mean a payment request is safe.
          </p>
        </header>

        <section className="panel community-panel">
          <h2>Get email updates</h2>
          <p className="community-intro">
            Confirm your email to receive an update when a new verified
            advisory is published. We don’t send empty daily emails or claim
            that every scam is reported.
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
            You must confirm by email. Each advisory email has an unsubscribe
            link.
          </p>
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

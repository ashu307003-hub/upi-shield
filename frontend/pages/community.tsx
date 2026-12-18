import Head from "next/head";
import { FormEvent, useEffect, useState } from "react";
import { ApiError } from "../lib/api/client";
import {
  CommunityFeedback,
  CommunityResponse,
  communityApi,
} from "../lib/api/community";

function messageFor(error: unknown) {
  return error instanceof ApiError
    ? error.message
    : error instanceof Error
      ? error.message
      : "The request could not be completed. Please try again.";
}

export default function CommunityPage() {
  const [context, setContext] = useState<"website" | "app">("website");
  const [feedbackMessage, setFeedbackMessage] = useState("");
  const [feedbackName, setFeedbackName] = useState("");
  const [feedbackEmail, setFeedbackEmail] = useState("");
  const [showcaseConsent, setShowcaseConsent] = useState(false);
  const [feedbackNotice, setFeedbackNotice] = useState("");
  const [feedbackError, setFeedbackError] = useState("");
  const [feedbackLoading, setFeedbackLoading] = useState(false);
  const [items, setItems] = useState<CommunityFeedback[]>([]);
  const [showcaseError, setShowcaseError] = useState("");
  const [reportNotice, setReportNotice] = useState("");
  const [reportError, setReportError] = useState("");
  const [reportLoading, setReportLoading] = useState(false);

  useEffect(() => {
    let active = true;
    communityApi
      .showcase()
      .then(({ items: published }) => {
        if (active) setItems(published);
      })
      .catch((error: unknown) => {
        if (active) setShowcaseError(messageFor(error));
      });
    return () => {
      active = false;
    };
  }, []);

  async function submitFeedback(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setFeedbackError("");
    setFeedbackNotice("");
    setFeedbackLoading(true);
    try {
      const response = await communityApi.submitFeedback({
        context,
        message: feedbackMessage,
        name: feedbackName || undefined,
        email: feedbackEmail || undefined,
        showcase_consent: showcaseConsent,
      });
      setFeedbackNotice(response.message);
      setFeedbackMessage("");
      setFeedbackName("");
      setFeedbackEmail("");
      setShowcaseConsent(false);
    } catch (error: unknown) {
      setFeedbackError(messageFor(error));
    } finally {
      setFeedbackLoading(false);
    }
  }

  async function submitReport(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setReportError("");
    setReportNotice("");
    setReportLoading(true);
    const form = event.currentTarget;
    const formData = new FormData(form);
    const image = formData.get("evidence");
    if (image instanceof File && image.size > 4 * 1024 * 1024) {
      setReportError("Choose an image no larger than 4 MB.");
      setReportLoading(false);
      return;
    }
    try {
      const response: CommunityResponse =
        await communityApi.submitScamReport(formData);
      setReportNotice(response.message);
      form.reset();
    } catch (error: unknown) {
      setReportError(messageFor(error));
    } finally {
      setReportLoading(false);
    }
  }

  return (
    <>
      <Head>
        <title>Community feedback and reports · UPI Shield</title>
        <meta
          name="description"
          content="Send private feedback or submit a UPI scam report for moderator review."
        />
      </Head>
      <main className="guide-page community-page">
        <header className="guide-header">
          <div className="eyebrow">COMMUNITY</div>
          <h1>Help us make UPI Shield more useful</h1>
          <p>
            Send feedback about the website or app, or submit a suspected UPI
            scam for private review. Reports are not public accusations. A
            moderator checks them against attributable sources before an alert
            can be published.
          </p>
        </header>

        <div className="community-columns">
          <section className="panel community-panel">
            <div className="eyebrow">FEEDBACK</div>
            <h2>Share a product suggestion</h2>
            <form className="community-form" onSubmit={submitFeedback}>
              <label>
                Feedback is about
                <select
                  className="select"
                  value={context}
                  onChange={(event) =>
                    setContext(
                      event.target.value === "app" ? "app" : "website",
                    )
                  }
                >
                  <option value="website">Website</option>
                  <option value="app">Android app</option>
                </select>
              </label>
              <label>
                Your feedback
                <textarea
                  className="input community-textarea"
                  minLength={10}
                  maxLength={2000}
                  required
                  value={feedbackMessage}
                  onChange={(event) => setFeedbackMessage(event.target.value)}
                  placeholder="What worked, what was confusing, or what should improve?"
                />
              </label>
              <label>
                Display name (optional)
                <input
                  className="input"
                  maxLength={80}
                  value={feedbackName}
                  onChange={(event) => setFeedbackName(event.target.value)}
                />
              </label>
              <label>
                Email for follow-up (optional)
                <input
                  className="input"
                  type="email"
                  maxLength={254}
                  value={feedbackEmail}
                  onChange={(event) => setFeedbackEmail(event.target.value)}
                />
              </label>
              <label className="community-checkbox">
                <input
                  type="checkbox"
                  checked={showcaseConsent}
                  onChange={(event) => setShowcaseConsent(event.target.checked)}
                />
                <span>
                  I agree that a moderator may edit this feedback and publish
                  it with my display name. It will not be shown without review.
                </span>
              </label>
              {feedbackError && (
                <p className="community-error" role="alert">{feedbackError}</p>
              )}
              {feedbackNotice && (
                <p className="community-success" role="status">{feedbackNotice}</p>
              )}
              <button className="button primary" disabled={feedbackLoading}>
                {feedbackLoading ? "Sending…" : "Send feedback"}
              </button>
            </form>
          </section>

          <section className="panel community-panel">
            <div className="eyebrow">SCAM REPORT</div>
            <h2>Submit a suspected fake payment or website</h2>
            <p className="community-intro">
              Describe what happened and include a source or website link if
              available. Screenshots are stored privately for review and are
              never published as submitted.
            </p>
            <form
              className="community-form"
              encType="multipart/form-data"
              onSubmit={submitReport}
            >
              <label>
                Report title
                <input
                  className="input"
                  name="title"
                  minLength={8}
                  maxLength={160}
                  required
                />
              </label>
              <label>
                What did you observe?
                <textarea
                  className="input community-textarea"
                  name="message"
                  minLength={20}
                  maxLength={2000}
                  required
                  placeholder="Describe the request or warning signs. Do not include passwords, PINs, or full account details."
                />
              </label>
              <label>
                Website URL (optional)
                <input className="input" type="url" name="website_url" />
              </label>
              <label>
                Contact name (optional)
                <input className="input" name="name" maxLength={80} />
              </label>
              <label>
                Contact email (optional)
                <input
                  className="input"
                  type="email"
                  name="email"
                  maxLength={254}
                />
              </label>
              <label>
                Screenshot evidence (optional, max 4 MB)
                <input
                  className="input"
                  type="file"
                  name="evidence"
                  accept="image/jpeg,image/png,image/webp"
                />
              </label>
              <label className="community-checkbox">
                <input
                  type="checkbox"
                  name="privacy_confirmation"
                  value="true"
                  required
                />
                <span>
                  I have removed UPI PINs, account details, phone numbers,
                  transaction references, and other personal information from
                  any screenshot. I understand the evidence is private and may
                  be reviewed by an administrator.
                </span>
              </label>
              {reportError && (
                <p className="community-error" role="alert">{reportError}</p>
              )}
              {reportNotice && (
                <p className="community-success" role="status">{reportNotice}</p>
              )}
              <button className="button primary" disabled={reportLoading}>
                {reportLoading ? "Submitting…" : "Submit private report"}
              </button>
            </form>
          </section>
        </div>

        <section className="community-showcase">
          <div className="eyebrow">PUBLISHED WITH PERMISSION</div>
          <h2>Community feedback</h2>
          {showcaseError && (
            <p className="community-error" role="alert">{showcaseError}</p>
          )}
          {items.length > 0 ? (
            <div className="community-columns">
              {items.map((item) => (
                <article className="guide-item" key={item.id}>
                  <div>
                    <h3>{item.context === "app" ? "Android app" : "Website"}</h3>
                    <p>{item.text}</p>
                    <p className="guide-next-step">{item.name}</p>
                  </div>
                </article>
              ))}
            </div>
          ) : !showcaseError ? (
            <p className="community-intro">
              No feedback has been approved for display yet. We only publish
              feedback when the person explicitly opts in.
            </p>
          ) : null}
        </section>
      </main>
    </>
  );
}

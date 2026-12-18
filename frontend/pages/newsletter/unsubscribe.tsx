import Head from "next/head";
import Link from "next/link";
import { useRouter } from "next/router";
import { useEffect, useState } from "react";
import { communityApi } from "../../lib/api/community";

export default function NewsletterUnsubscribePage() {
  const router = useRouter();
  const [token, setToken] = useState("");
  const [linkHandled, setLinkHandled] = useState(false);
  const [message, setMessage] = useState(
    "Select the button below to stop receiving email updates.",
  );
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (!router.isReady || token || linkHandled) return;
    const queryToken = router.query.token;
    if (typeof queryToken !== "string") {
      setMessage("");
      setError("This unsubscribe link is incomplete.");
      return;
    }
    setToken(queryToken);
  }, [router.isReady, router.query.token, token, linkHandled]);

  async function unsubscribe() {
    if (!token) return;
    setError("");
    setLoading(true);
    try {
      const result = await communityApi.unsubscribe(token);
      setMessage(result.message);
      setLinkHandled(true);
      setToken("");
      void router.replace("/newsletter/unsubscribe", undefined, {
        shallow: true,
      });
    } catch (failure: unknown) {
      setMessage("");
      setError(
        failure instanceof Error
          ? failure.message
          : "Could not process this link. Please try again.",
      );
    } finally {
      setLoading(false);
    }
  }

  return (
    <>
      <Head>
        <title>Unsubscribe · UPI Shield</title>
        <meta name="referrer" content="no-referrer" />
      </Head>
      <main className="guide-page community-page">
        <section className="panel community-panel">
          <div className="eyebrow">EMAIL UPDATES</div>
          <h1>Newsletter preferences</h1>
          {error ? (
            <p className="community-error" role="alert">{error}</p>
          ) : (
            <p className="community-success" role="status">{message}</p>
          )}
          {token && (
            <button
              type="button"
              className="button primary"
              disabled={loading}
              onClick={() => void unsubscribe()}
            >
              {loading ? "Unsubscribing…" : "Unsubscribe"}
            </button>
          )}
          <Link className="button" href="/alerts">Back to advisories</Link>
        </section>
      </main>
    </>
  );
}

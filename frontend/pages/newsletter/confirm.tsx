import Head from "next/head";
import Link from "next/link";
import { useRouter } from "next/router";
import { useEffect, useState } from "react";
import { communityApi } from "../../lib/api/community";

export default function NewsletterConfirmPage() {
  const router = useRouter();
  const [token, setToken] = useState("");
  const [linkHandled, setLinkHandled] = useState(false);
  const [message, setMessage] = useState(
    "Select the button below to confirm your email address.",
  );
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (!router.isReady || token || linkHandled) return;
    const queryToken = router.query.token;
    if (typeof queryToken !== "string") {
      setMessage("");
      setError("This confirmation link is incomplete.");
      return;
    }
    setToken(queryToken);
  }, [router.isReady, router.query.token, token, linkHandled]);

  async function confirm() {
    if (!token) return;
    setError("");
    setLoading(true);
    try {
      const result = await communityApi.confirmSubscription(token);
      setMessage(result.message);
      setLinkHandled(true);
      setToken("");
      void router.replace("/newsletter/confirm", undefined, { shallow: true });
    } catch (failure: unknown) {
      setMessage("");
      setError(
        failure instanceof Error
          ? failure.message
          : "Could not confirm this email. Please try subscribing again.",
      );
    } finally {
      setLoading(false);
    }
  }

  return (
    <>
      <Head>
        <title>Confirm newsletter · UPI Shield</title>
        <meta name="referrer" content="no-referrer" />
      </Head>
      <main className="guide-page community-page">
        <section className="panel community-panel">
          <div className="eyebrow">EMAIL UPDATES</div>
          <h1>Newsletter confirmation</h1>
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
              onClick={() => void confirm()}
            >
              {loading ? "Confirming…" : "Confirm subscription"}
            </button>
          )}
          <Link className="button" href="/alerts">Back to advisories</Link>
        </section>
      </main>
    </>
  );
}

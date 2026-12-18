import Head from "next/head";
import Link from "next/link";

const productAreas = [
  {
    title: "Check websites before you trust them",
    detail:
      "Review domain and page signals, saved findings, and the evidence available to UPI Shield.",
  },
  {
    title: "Review links and payment QR codes",
    detail:
      "Inspect supported links and QR payment details before taking action. A scan does not start or approve a payment.",
  },
  {
    title: "Use the tools where you need them",
    detail:
      "Use the website dashboard, Android app, or browser extension to review supported checks.",
  },
];

export default function AboutPage() {
  return (
    <>
      <Head>
        <title>About UPI Shield</title>
        <meta
          name="description"
          content="Learn what UPI Shield helps you check and how to use its website and Android app."
        />
      </Head>
      <main className="guide-page">
        <header className="guide-header">
          <div className="eyebrow">ABOUT UPI SHIELD</div>
          <h1>Pause and check before you pay</h1>
          <p>
            UPI Shield brings website checks, link and QR review, saved
            findings, and community scam advisories into one place. It helps
            you notice warning signs before you decide what to do.
          </p>
          <div className="guide-actions">
            <Link href="/login" className="button primary">
              Get started
            </Link>
            <Link href="/getting-started" className="button">
              See how features work
            </Link>
            <Link href="/download-app" className="button">
              Android app
            </Link>
          </div>
        </header>

        <section className="guide-list" aria-label="What UPI Shield helps with">
          {productAreas.map((area, index) => (
            <article className="guide-item" key={area.title}>
              <span className="guide-step" aria-hidden="true">
                {String(index + 1).padStart(2, "0")}
              </span>
              <div>
                <h2>{area.title}</h2>
                <p>{area.detail}</p>
              </div>
            </article>
          ))}
        </section>

        <aside className="guide-safety-note">
          <h2>Use it as one source of information</h2>
          <p>
            A warning is a reason to stop and verify. A low, unknown, or
            unavailable result is not proof of safety. Never share your UPI PIN
            or approve a payment to test a warning.
          </p>
        </aside>

        <div className="guide-actions">
          <Link href="/alerts" className="button">
            Verified scam advisories
          </Link>
          <Link href="/community" className="button">
            Feedback and scam reports
          </Link>
        </div>
      </main>
    </>
  );
}

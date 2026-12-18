import Head from "next/head";
import Link from "next/link";

const userGuides = [
  {
    title: "Check a website",
    description:
      "Enter a website you are authorized to review. UPI Shield inspects available page and domain signals and saves the analysis for your account.",
    next: "Open Website checks after signing in.",
  },
  {
    title: "Review a saved check",
    description:
      "Open a saved result to review its risk indicators, evidence, and limitations. A score is an assessment, not proof that a website or payment is safe.",
    next: "Use the result details and report options for follow-up.",
  },
  {
    title: "Review a payment screenshot",
    description:
      "Upload a payment screenshot to check readable wording and warning signs. UPI Shield masks some visible details and does not save this image.",
    next: "Treat this as a text review only. Confirm payment in your bank or UPI app; a screenshot cannot prove funds arrived.",
  },
  {
    title: "Explore website connections",
    description:
      "The connections view summarizes relationships represented by the data available to UPI Shield. An empty or unknown result does not verify a site.",
    next: "Choose Website connections from the signed-in navigation.",
  },
  {
    title: "Use the browser extension",
    description:
      "Configure the trusted API and sign in to the dashboard. The extension checks supported clicked links; it does not inspect every route by which a page can open.",
    next: "Follow the installation guide in the extension package.",
  },
  {
    title: "Use the Android app",
    description:
      "Sign in with your account to check links, scan QR codes, view saved activity, and access your profile. Scanning does not initiate a payment.",
    next: "The app requires internet access to request assessments from UPI Shield.",
  },
];

export default function GettingStartedPage() {
  return (
    <>
      <Head>
        <title>Getting started · UPI Shield</title>
        <meta
          name="description"
          content="Learn what UPI Shield features do, how to use them, and what their results mean."
        />
      </Head>
      <main className="guide-page">
        <header className="guide-header">
          <div className="eyebrow">UPI SHIELD GUIDE</div>
          <h1>Get started with UPI Shield</h1>
          <p>
            Use website and payment-link checks to review available warning
            signs before you continue. UPI Shield provides decision support; it
            cannot guarantee that a website, QR code, or recipient is safe.
          </p>
          <div className="guide-actions">
            <Link href="/login" className="button primary">
              Sign in or create an account
            </Link>
            <Link href="/terms" className="button">
              Read the Terms
            </Link>
            <Link href="/download-app" className="button">
              Android app download
            </Link>
          </div>
        </header>

        <section className="guide-list" aria-label="Feature instructions">
          {userGuides.map((guide, index) => (
            <article className="guide-item" key={guide.title}>
              <span className="guide-step" aria-hidden="true">
                {String(index + 1).padStart(2, "0")}
              </span>
              <div>
                <h2>{guide.title}</h2>
                <p>{guide.description}</p>
                <p className="guide-next-step">{guide.next}</p>
              </div>
            </article>
          ))}
        </section>

        <aside className="guide-safety-note">
          <h2>Before acting on a result</h2>
          <p>
            Never share your UPI PIN, password, or one-time code with someone
            who contacts you. Do not approve a payment as part of a check.
            Confirm payment requests with the intended recipient through a
            separate trusted channel.
          </p>
        </aside>

        <section className="guide-actions" aria-label="More UPI Shield resources">
          <Link href="/about" className="button">
            About UPI Shield
          </Link>
          <Link href="/alerts" className="button">
            Source-linked scam advisories
          </Link>
          <Link href="/community" className="button">
            Share feedback or report a scam
          </Link>
        </section>
      </main>
    </>
  );
}

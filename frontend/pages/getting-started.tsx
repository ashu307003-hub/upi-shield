import Head from "next/head";
import Link from "next/link";
import { AndroidAppCallout } from "../components/AndroidAppCallout";

const userGuides = [
  {
    symbol: "URL",
    title: "Check a website",
    description:
      "Enter a website you are authorized to review. UPI Shield inspects available page and domain signals and saves the analysis for your account.",
    next: "Open Website checks after signing in.",
  },
  {
    symbol: "LOG",
    title: "Review a saved check",
    description:
      "Open a saved result to review its risk indicators, evidence, and limitations. A score is an assessment, not proof that a website or payment is safe.",
    next: "Use the result details and report options for follow-up.",
  },
  {
    symbol: "IMG",
    title: "Review a website screenshot",
    description:
      "Upload a screenshot to inspect visible page and brand signals. Screenshot analysis cannot prove that a live website is genuine.",
    next: "Sign in and choose the screenshot analysis option on Website checks.",
  },
  {
    symbol: "PAY",
    title: "Review a payment screenshot",
    description:
      "Upload a payment screenshot to check readable wording and warning signs. UPI Shield masks some visible details and does not save this image.",
    next: "Treat this as a text review only. Confirm payment in your bank or UPI app; a screenshot cannot prove funds arrived.",
  },
  {
    symbol: "PDF",
    title: "Download PDF reports",
    description:
      "Create a report of available website checks and evaluation results from your signed-in dashboard.",
    next: "Reports depend on the API being available.",
  },
  {
    symbol: "APK",
    title: "Inspect an Android app file",
    description:
      "Review an APK's structure and compare its signing information with available references. An unknown match is not proof that an app is malicious or safe.",
    next: "Use the app-file inspection option on Website checks.",
  },
  {
    symbol: "REF",
    title: "Use provider references and scam advisories",
    description:
      "Browse provider information and source-linked safety advisories. These references do not verify a specific recipient or payment request.",
    next: "Open Provider references or Scam advisories from the website.",
  },
  {
    symbol: "MSG",
    title: "Send feedback or a scam report",
    description:
      "Submit product feedback or suspected scam information for review.",
    next: "Use the Feedback and reports page.",
  },
  {
    symbol: "EXT",
    title: "Use the browser extension",
    description:
      "Configure the trusted API and sign in to the dashboard. The extension checks supported clicked links; it does not inspect every route by which a page can open.",
    next: "Follow the installation guide in the extension package.",
  },
  {
    symbol: "APP",
    title: "Use the Android app",
    description:
      "Sign in to quick-check supported UPI links, scan QR codes, review payment screenshots, and view saved activity. Scanning does not initiate a payment.",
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

        <AndroidAppCallout />

        <h2 className="guide-section-title">Website and companion tools</h2>
        <section className="guide-list" aria-label="Feature instructions">
          {userGuides.map((guide) => (
            <article className="guide-item" key={guide.title}>
              <span className="guide-feature-mark" aria-hidden="true">
                {guide.symbol}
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

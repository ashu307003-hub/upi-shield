import Link from "next/link";

export function AndroidAppCallout({ compact = false }: { compact?: boolean }) {
  return (
    <aside
      className={`android-app-callout${compact ? " compact" : ""}`}
      aria-labelledby="android-app-callout-title"
    >
      <div className="android-app-callout-marks" aria-hidden="true">
        <span>QR</span>
        <span>UPI</span>
        <span>SHARE</span>
      </div>
      <div className="android-app-callout-copy">
        <p className="android-app-callout-kicker">ANDROID APP ONLY</p>
        <h2 id="android-app-callout-title">
          Scan QR codes and check shared payment links
        </h2>
        <p>
          These tools are not available on the website. Download the Android
          app to scan supported UPI QR codes, quick-check UPI links, or send a
          link to UPI Shield from another app.
        </p>
        <Link className="button primary" href="/download-app">
          Download the Android app
        </Link>
      </div>
    </aside>
  );
}

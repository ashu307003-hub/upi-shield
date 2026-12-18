import Head from "next/head";
import Link from "next/link";

const androidDemoUrl =
  "https://github.com/ashu307003-hub/upi-shield/releases/download/android-demo-v1.1.3/app-release.apk";

export default function DownloadAppPage() {
  return (
    <>
      <Head>
        <title>Download the Android app · UPI Shield</title>
        <meta
          name="description"
          content="Download the UPI Shield Android college-demo build and review installation and safety details."
        />
      </Head>
      <main className="guide-page">
        <header className="guide-header">
          <div className="eyebrow">ANDROID APP</div>
          <h1>Install UPI Shield on your phone</h1>
          <p>
            This Android package can be downloaded and installed directly on a
            compatible phone. A computer connection is not required.
          </p>
          <div className="guide-actions">
            <a
              className="button primary"
              href={androidDemoUrl}
              rel="noreferrer"
            >
              Download Android demo APK
            </a>
            <Link href="/getting-started" className="button">
              Read the feature guide
            </Link>
          </div>
          <p className="guide-next-step">
            Version 1.1.3 (version code 5) includes payment screenshot review
            and fixes multipart screenshot uploads. The APK is about 43 MB. It
            checks visible wording only and cannot confirm that funds arrived.
            Use this release; v1.1.1 could not launch, and v1.1.2 could not
            upload screenshots.
          </p>
        </header>

        <section className="guide-list" aria-label="Download and installation details">
          <article className="guide-item">
            <span className="guide-step" aria-hidden="true">01</span>
            <div>
              <h2>For college demonstration and testing</h2>
              <p>
                This is a debug-signed test build, not a production release.
                Android may show an unknown-app warning when installing it.
                Install only a copy obtained from this official project release.
                It is not a Play Store app and its signing certificate does not
                verify publisher identity.
              </p>
            </div>
          </article>
          <article className="guide-item">
            <span className="guide-step" aria-hidden="true">02</span>
            <div>
              <h2>Install from your phone</h2>
              <p>
                Download the APK, open it from Downloads, and follow Android’s
                prompt to allow installation for the browser or file manager
                you used. Android 7.0 or newer is required.
              </p>
              <p>
                SHA-256:{" "}
                <code>
                  3DB544057A11CA20A09806DB96A1DC95463713B38E746FB3430298A692CED9B7
                </code>
              </p>
            </div>
          </article>
          <article className="guide-item">
            <span className="guide-step" aria-hidden="true">03</span>
            <div>
              <h2>Internet access is required</h2>
              <p>
                Sign-in and security assessments contact the UPI Shield service.
                The app does not include an offline threat database; a scan
                without a successful server response is not a safety result.
              </p>
            </div>
          </article>
        </section>

        <aside className="guide-safety-note">
          <h2>Before installing</h2>
          <p>
            This debug-signed build is for testing only; its signature does not
            verify publisher identity. Do not use it for payments or treat an
            assessment as a guarantee. The release was installed and launched
            on a test phone; production signing and interactive feature checks
            remain outstanding.
          </p>
        </aside>
      </main>
    </>
  );
}

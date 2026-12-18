import Head from "next/head";
import { LegalDocument } from "../components/LegalDocument";

export default function PrivacyPolicy() {
  return (
    <>
      <Head>
        <title>Privacy Policy · UPI Shield</title>
        <meta name="robots" content="noindex" />
      </Head>
      <LegalDocument title="Privacy Policy">
        <section>
          <h2>Information handled by the service</h2>
          <p>
            Account information can include your name, email address, mobile
            number, and account type. New registrations do not request student
            or employment details. Older accounts may still have those profile
            details or an uploaded student ID card.
            The service also handles URLs, screenshots, page evidence, analysis
            results, and application files submitted for authorized checks.
            Community feedback can include an optional display name and contact
            email. Private scam reports can include an optional name, email,
            website address, and image evidence. Newsletter subscriptions store
            an email address, confirmation status, and unsubscribe state.
          </p>
        </section>

        <section>
          <h2>Account access and activity</h2>
          <p>
            The web dashboard uses a seven-day HttpOnly session cookie.
            The Android app stores its session token using secure device
            storage.
            Successful sign-in notifications include the sign-in time and
            source IP address in an email to the account holder. Aggregate
            page-view analytics store route counts only and do not persist
            visitor IP addresses, cookies, or identifiers.
          </p>
          <p>
            Activity events use the configured retention period, which is 180
            days by default. Account profiles, detection records, screenshots,
            and evidence files are not covered by that activity-log cleanup;
            this codebase does not define an automatic retention period for
            them. The operator must set and publish those retention rules.
          </p>
        </section>

        <section>
          <h2>How information is used and stored</h2>
          <p>
            Submitted material is processed to produce investigation results
            and may be saved with those results. Account and detection records
            are stored by the configured database. Evidence and student ID
            files are stored by the configured service deployment; student ID
            files are intended to be available only to their signed-in owner.
          </p>
          <p>
            When Google Drive screenshot storage is enabled, screenshots are
            processed by Google and kept in a private folder in the configured
            Drive account, subject to that account's storage settings. They are
            not shared as public links; the API checks the signed-in user's
            access before returning a screenshot. Local screenshot storage may
            be temporary and can be cleared by a service restart or deployment.
          </p>
          <p>
            Website checks can contact the submitted site and use configured
            DNS, TLS, domain-registration, email, hosting, database, or other
            infrastructure providers. Browser-extension checks send clicked
            external URLs to the API configured by the user. The operator must
            identify the actual providers and any cross-border processing for
            its deployment before launch.
          </p>
          <p>
            Feedback and scam reports are queued for administrator review.
            Report text and image evidence are not part of the public showcase.
            A feedback item is displayed publicly only when the submitter opts
            in and an administrator approves moderator-edited text. Scam
            advisories are published separately and include an HTTPS source
            selected by an administrator. Confirmed newsletter subscribers
            receive email when an advisory is published; emails include an
            unsubscribe link. The service does not currently define an
            automatic retention period for community submissions or
            newsletter records.
          </p>
        </section>

        <section>
          <h2>Your choices and requests</h2>
          <p>
            You can sign out to end the current web session. This application
            does not currently provide self-service account, submission, or
            evidence deletion. You can unsubscribe from email updates through
            the link in an advisory email. Contact the operator to ask about
            access, correction, or deletion requests and applicable retention
            requirements.
          </p>
          <p>
            Privacy contact:{" "}
            <strong>[Add a monitored privacy contact address]</strong>
          </p>
        </section>

        <section>
          <h2>Security and policy updates</h2>
          <p>
            Access controls protect dashboard records and private ID-card
            downloads. No online service can guarantee absolute security. The
            operator must document its safeguards, incident process, effective
            date, and how material policy changes will be communicated.
          </p>
        </section>
      </LegalDocument>
    </>
  );
}

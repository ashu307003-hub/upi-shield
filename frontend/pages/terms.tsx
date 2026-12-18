import Head from "next/head";
import { LegalDocument } from "../components/LegalDocument";

export default function TermsOfService() {
  return (
    <>
      <Head>
        <title>Terms of Service · UPI Shield</title>
        <meta name="robots" content="noindex" />
      </Head>
      <LegalDocument title="Terms of Service">
        <section>
          <h2>Purpose of the service</h2>
          <p>
            UPI Shield provides tools for authorized defensive research and
            investigation of suspected payment-brand abuse. It does not process
            payments, verify a recipient with a payment network, or guarantee
            that a website or payment request is safe.
          </p>
        </section>

        <section>
          <h2>Use only with permission</h2>
          <p>
            You may submit a website, screenshot, or application for analysis
            only when you own it or have permission to test it. Do not use the
            service to access systems unlawfully, disrupt services, or collect
            real payment credentials, PINs, one-time codes, passwords, or
            session tokens.
          </p>
        </section>

        <section>
          <h2>Accounts and submitted material</h2>
          <p>
            Keep your account details accurate and protect your sign-in
            credentials. You are responsible for ensuring that you have the
            rights and permissions needed to submit URLs, screenshots,
            application files, and other material. Submitted material may
            contain personal or sensitive information; do not include
            information that is not needed for an authorized check.
          </p>
        </section>

        <section>
          <h2>Analysis results</h2>
          <p>
            Risk scores summarize configured signals. They are not probabilities
            of fraud, legal determinations, or proof of ownership or intent.
            Results can be incomplete or incorrect. Review the underlying
            evidence and use independent judgment before taking action.
          </p>
        </section>

        <section>
          <h2>Community submissions and advisories</h2>
          <p>
            Do not include UPI PINs, passwords, one-time codes, complete account
            details, or other sensitive information in feedback or reports.
            Submit only material you are authorized to share. Reports are
            private submissions for review, not public accusations or a
            replacement for contacting your bank or the appropriate official
            reporting service. Community advisories are informational,
            source-linked, and may be incomplete or delayed.
          </p>
          <p>
            Feedback is shown publicly only with your explicit permission and
            after administrator review. By requesting newsletter updates, you
            agree to receive email when a new source-verified advisory is
            published; you can unsubscribe using the link in each email.
          </p>
        </section>

        <section>
          <h2>Availability and operator details</h2>
          <p>
            Features depend on the service operator’s deployment and may be
            unavailable when required services are offline. Before launch, the
            operator must publish its legal name, contact address, governing
            law, complaint process, and any additional terms that apply.
          </p>
          <p>
            Operator: <strong>[Add the operator’s legal name and contact details]</strong>
          </p>
        </section>
      </LegalDocument>
    </>
  );
}

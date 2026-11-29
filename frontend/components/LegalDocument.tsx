import Link from "next/link";
import type { ReactNode } from "react";

export function LegalDocument({
  title,
  children,
}: {
  title: string;
  children: ReactNode;
}) {
  return (
    <article className="legal-page">
      <header className="legal-page-header">
        <p className="eyebrow">UPI SHIELD · POLICY</p>
        <h1>{title}</h1>
        <p>Draft for review before public launch</p>
      </header>

      <aside className="legal-draft-notice" role="note">
        <strong>Operator review required</strong>
        <p>
          Add the service operator’s legal name and contact details, confirm
          deployment-specific data practices and retention, and have this draft
          reviewed for the jurisdictions where the service is offered.
        </p>
      </aside>

      <div className="legal-document">{children}</div>

      <nav className="legal-page-links" aria-label="Policy pages">
        <Link href="/terms">Terms of Service</Link>
        <Link href="/privacy">Privacy Policy</Link>
        <Link href="/login">Sign in</Link>
      </nav>
    </article>
  );
}

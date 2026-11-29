import Head from "next/head";
import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import { SkeletonTable } from "../components/SkeletonTable";
import { ApiError } from "../lib/api/client";
import { providersApi } from "../lib/api/providers";
import type { PaymentProviderDirectory } from "../lib/api/providers";

export default function ProvidersPage() {
  const [directory, setDirectory] = useState<PaymentProviderDirectory | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const loadDirectory = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      setDirectory(await providersApi.directory());
    } catch (loadError: unknown) {
      setError(
        loadError instanceof ApiError
          ? loadError.message
          : "The provider directory could not be loaded. Try again."
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadDirectory();
  }, [loadDirectory]);

  return (
    <>
      <Head>
        <title>Payment provider references · UPI Shield</title>
        <meta
          name="description"
          content="Source-backed payment provider and UPI handle references used by UPI Shield."
        />
      </Head>
      <main className="main-content">
        <header className="page-header">
          <div>
            <div className="eyebrow">REFERENCE DATA</div>
            <h1>Payment provider directory</h1>
            <p>
              Official-source references for provider attribution. A directory
              match does not establish regulatory approval, authenticate an
              installed app, or prove that a page, payee, or payment request is
              safe.
            </p>
          </div>
          <div className="header-actions">
            <Link href="/" className="button">Back to checks</Link>
            <button className="button" onClick={() => void loadDirectory()} disabled={loading}>
              {loading ? "Refreshing…" : "Refresh"}
            </button>
          </div>
        </header>

        {error ? (
          <div className="empty" role="alert">
            <p>{error}</p>
            <button className="button" onClick={() => void loadDirectory()}>
              Try again
            </button>
          </div>
        ) : null}

        {loading ? (
          <SkeletonTable label="Loading provider references" columns={5} rows={6} />
        ) : directory ? (
          <>
            <p className="muted-note">
              {directory.coverage} Updated {directory.updated_on}. {directory.caveat}
            </p>
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Provider</th>
                    <th>Category</th>
                    <th>Source-backed domains</th>
                    <th>Source-backed UPI suffixes</th>
                    <th>Sources</th>
                  </tr>
                </thead>
                <tbody>
                  {directory.providers.map((provider) => {
                    const verifiedDomains = provider.official_domains.filter(
                      (domain) => domain.status === "verified"
                    );
                    const candidateDomains = provider.official_domains.filter(
                      (domain) => domain.status === "unverified"
                    );
                    const verifiedHandles = provider.upi_handles.filter(
                      (handle) => handle.status === "verified"
                    );

                    return (
                      <tr key={provider.id}>
                        <td>
                          <strong>{provider.name}</strong>
                          {provider.operator ? <small>{provider.operator}</small> : null}
                          <small>
                            {provider.status === "verified"
                              ? "Official identity source reviewed"
                              : "Unverified candidate; not used for matching"}
                          </small>
                        </td>
                        <td>{provider.category.replaceAll("_", " ")}</td>
                        <td>
                          {verifiedDomains.length
                            ? verifiedDomains.map((domain) => (
                                <span className="provider-value" key={domain.domain}>
                                  {domain.domain}
                                </span>
                              ))
                            : "No verified domain listed"}
                          {candidateDomains.map((domain) => (
                            <small className="provider-value" key={`candidate-${domain.domain}`}>
                              {domain.domain} - unverified; not used in matching
                            </small>
                          ))}
                        </td>
                        <td>
                          {verifiedHandles.length
                            ? verifiedHandles.map((handle) => (
                                <span className="provider-value" key={handle.suffix}>
                                  @{handle.suffix}
                                </span>
                              ))
                            : "No verified suffix listed"}
                          {provider.upi_handles
                            .filter((handle) => handle.status === "unverified")
                            .map((handle) => (
                              <small className="provider-value" key={`candidate-${handle.suffix}`}>
                                @{handle.suffix} - unverified; not used in checks
                              </small>
                            ))}
                        </td>
                        <td>
                          {provider.sources.length ? provider.sources.map((source) => (
                            <a
                              className="provider-source"
                              href={source.url}
                              key={source.id}
                              rel="noopener noreferrer"
                              target="_blank"
                            >
                              {source.name}
                            </a>
                          )) : "No official source verified"}
                          <small>Reviewed {provider.reviewed_on}</small>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </>
        ) : null}
      </main>
    </>
  );
}

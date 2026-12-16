import Head from "next/head";
import Link from "next/link";
import { useEffect, useState } from "react";
import { SkeletonTable } from "../../components/SkeletonTable";
import { useAuth } from "../../lib/auth-context";
import {
  adminApi,
  type AdminWorkItem,
  type AdminWorkItemsResponse,
} from "../../lib/api/admin";

const priorityLabels = {
  high: "High priority",
  medium: "Medium priority",
  low: "Low priority",
};

const statusLabels: Record<AdminWorkItem["status"], string> = {
  complete: "Complete",
  implemented: "Implemented",
  open: "Open",
  in_progress: "In progress",
  blocked: "Blocked",
  needs_verification: "Needs verification",
  audit: "Needs audit",
};

const verificationLabels: Record<AdminWorkItem["verification"], string> = {
  confirmed: "Confirmed",
  partial: "Partly verified",
  pending: "Not yet verified",
  blocked: "Verification blocked",
};

const itemGroups: Array<{
  kind: AdminWorkItem["kind"];
  title: string;
  description: string;
}> = [
  {
    kind: "completed",
    title: "Completed work",
    description: "Work with a confirmed completion result.",
  },
  {
    kind: "feature",
    title: "Feature inventory",
    description:
      "Implemented product areas and the evidence or checks still needed.",
  },
  {
    kind: "follow_up",
    title: "Remaining work",
    description: "Open, blocked, and review items with completion criteria.",
  },
];

function WorkItemCard({ item }: { item: AdminWorkItem }) {
  return (
    <article className="admin-work-item">
      <header className="admin-work-item-header">
        <div>
          <div className="eyebrow">{item.area}</div>
          <h3>{item.title}</h3>
        </div>
        <div className="admin-work-item-badges">
          {item.priority && (
            <span className={`admin-work-priority priority-${item.priority}`}>
              {priorityLabels[item.priority]}
            </span>
          )}
          <span className={`admin-work-status status-${item.status}`}>
            {statusLabels[item.status]}
          </span>
          <span className={`admin-work-verification verification-${item.verification}`}>
            {verificationLabels[item.verification]}
          </span>
        </div>
      </header>
      <p className="admin-work-summary">{item.summary}</p>
      <div className="admin-work-evidence">
        <strong>Evidence and status basis</strong>
        <p>{item.evidence}</p>
      </div>
      <h4>
        {item.kind === "completed" ? "Completion details" : "Next steps / acceptance criteria"}
      </h4>
      <ul>
        {item.acceptance_criteria.map((criterion) => (
          <li key={criterion}>{criterion}</li>
        ))}
      </ul>
    </article>
  );
}

export default function AdminWorkItemsPage() {
  const { isAdmin } = useAuth();
  const [workList, setWorkList] = useState<AdminWorkItemsResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [reloadCount, setReloadCount] = useState(0);

  useEffect(() => {
    if (!isAdmin) return;
    let active = true;
    setLoading(true);
    setError("");

    adminApi
      .workItems()
      .then((response) => {
        if (active) setWorkList(response);
      })
      .catch((loadError: unknown) => {
        if (!active) return;
        setError(
          loadError instanceof Error
            ? loadError.message
            : "Could not load the project-status tracker.",
        );
      })
      .finally(() => {
        if (active) setLoading(false);
      });

    return () => {
      active = false;
    };
  }, [isAdmin, reloadCount]);

  if (!isAdmin) {
    return (
      <section className="admin-access-denied">
        <div className="eyebrow">ADMIN AREA</div>
        <h1>You can’t open this page</h1>
        <p>This project-status tracker is only available to the admin account.</p>
        <Link href="/" className="button primary">Back to website checks</Link>
      </section>
    );
  }

  return (
    <>
      <Head>
        <title>Project status · UPI Shield Admin</title>
      </Head>
      <div className="admin-page">
        <header className="page-header">
          <div>
            <div className="eyebrow">ADMIN AREA</div>
            <h1>Project status</h1>
            <p>
              Completed work, implemented product features, and what remains
              before each area is fully verified.
            </p>
          </div>
          <div className="admin-retention-badge">
            {workList ? `Status reviewed ${workList.as_of}` : "Admin-only tracker"}
          </div>
        </header>

        {loading && (
          <div className="panel admin-loading">
            <p>Loading project status</p>
            <SkeletonTable label="Loading project status" columns={2} rows={4} />
          </div>
        )}

        {!loading && error && (
          <div className="login-error" role="alert">
            <p>{error}</p>
            <button
              className="button"
              onClick={() => setReloadCount((count) => count + 1)}
              type="button"
            >
              Try again
            </button>
          </div>
        )}

        {!loading && !error && workList && (
          <div className="admin-work-groups">
            <section className="admin-work-summary-grid" aria-label="Project status totals">
              <article className="admin-metric">
                <span className="admin-metric-label">COMPLETED ITEMS</span>
                <strong>{workList.items.filter((item) => item.kind === "completed").length}</strong>
                <small>Completion is shown only when supported by recorded evidence.</small>
              </article>
              <article className="admin-metric">
                <span className="admin-metric-label">PRODUCT FEATURES</span>
                <strong>{workList.items.filter((item) => item.kind === "feature").length}</strong>
                <small>Implementation and verification status are displayed separately.</small>
              </article>
              <article className="admin-metric">
                <span className="admin-metric-label">FOLLOW-UPS</span>
                <strong>{workList.items.filter((item) => item.kind === "follow_up").length}</strong>
                <small>Includes open, blocked, and audit work.</small>
              </article>
            </section>
            {itemGroups.map((group) => {
              const items = workList.items.filter((item) => item.kind === group.kind);
              return (
                <section
                  className="admin-work-group"
                  aria-label={group.title}
                  key={group.kind}
                >
                  <header className="admin-section-heading">
                    <div>
                      <div className="eyebrow">PROJECT TRACKER</div>
                      <h2>{group.title}</h2>
                      <p>{group.description}</p>
                    </div>
                    <span className="admin-count">{items.length} ITEMS</span>
                  </header>
                  {items.length > 0 ? (
                    <div className="admin-work-list">
                      {items.map((item) => (
                        <WorkItemCard item={item} key={item.id} />
                      ))}
                    </div>
                  ) : (
                    <p className="admin-work-empty">No items in this section.</p>
                  )}
                </section>
              );
            })}
          </div>
        )}
        <p className="admin-work-note">
          Status is based on the evidence described on each item. “Implemented”
          means code is present; it does not by itself mean production behavior
          or every platform has passed black-box testing.
        </p>
      </div>
    </>
  );
}

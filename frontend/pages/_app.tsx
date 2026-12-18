import type { AppProps } from "next/app";
import Link from "next/link";
import { useRouter } from "next/router";
import { useEffect, useState } from "react";
import { AuthProvider, type Analyst } from "../lib/auth-context";
import { authApi } from "../lib/api/auth";
import { ApiError } from "../lib/api/client";
import { systemApi } from "../lib/api/system";
import "../styles/globals.css";

function LoadingScreen({ message }: { message: string }) {
  return (
    <div className="auth-loading">
      <span className="brand-mark">U</span>
      <span>{message}</span>
    </div>
  );
}

export default function App({ Component, pageProps }: AppProps) {
  const [sidebarOpen, setSidebarOpen] = useState(true);
  const [user, setUser] = useState<Analyst | null>(null);
  const [authStatus, setAuthStatus] = useState<
    "loading" | "authenticated" | "anonymous" | "error"
  >("loading");
  const [authError, setAuthError] = useState("");
  const [checkAttempt, setCheckAttempt] = useState(0);
  const router = useRouter();
  const isLoginPage = router.pathname === "/login";
  const isAdminLoginPage = router.pathname === "/admin/login";
  const isSignInPage = isLoginPage || isAdminLoginPage;
  const isAdminRoute =
    router.pathname === "/admin" || router.pathname.startsWith("/admin/");
  const isPasswordResetPage = router.pathname === "/reset-password";
  const isPublicPage =
    isSignInPage ||
    isPasswordResetPage ||
    router.pathname === "/getting-started" ||
    router.pathname === "/download-app" ||
    router.pathname === "/about" ||
    router.pathname === "/community" ||
    router.pathname === "/alerts" ||
    router.pathname === "/newsletter/confirm" ||
    router.pathname === "/newsletter/unsubscribe" ||
    router.pathname === "/terms" ||
    router.pathname === "/privacy";

  useEffect(() => {
    if (!router.isReady) return;

    const recordVisit = (path: string) => {
      const cleanPath = path.split("?")[0].split("#")[0];
      void systemApi.recordVisit(cleanPath).catch((error: unknown) => {
        console.warn("Could not record aggregate page view", error);
      });
    };
    const handleRouteChange = (path: string) => recordVisit(path);
    recordVisit(router.asPath);
    router.events.on("routeChangeComplete", handleRouteChange);

    return () => {
      router.events.off("routeChangeComplete", handleRouteChange);
    };
  }, [router.isReady, router.events]);

  useEffect(() => {
    if (!router.isReady) return;

    let active = true;
    authApi
      .currentUser()
      .then((payload) => payload.user)
      .catch((error: unknown) => {
        if (error instanceof ApiError && error.status === 401) return null;
        throw error;
      })
      .then((analyst) => {
        if (!active) return;
        setUser(analyst);
        setAuthError("");
        setAuthStatus(analyst ? "authenticated" : "anonymous");
        if (!analyst && !isPublicPage) {
          void router.replace({
            pathname: "/login",
            query: { next: router.asPath },
          });
        } else if (analyst && isSignInPage) {
          void router.replace(analyst.is_admin ? "/admin" : "/");
        } else if (analyst?.is_admin && !isAdminRoute && !isPublicPage) {
          void router.replace("/admin");
        }
      })
      .catch((error: unknown) => {
        if (!active) return;
        setAuthError(
          error instanceof Error
            ? error.message
            : "Could not check your sign-in status"
        );
        setAuthStatus("error");
      });

    return () => {
      active = false;
    };
  }, [checkAttempt, isAdminRoute, isPublicPage, isSignInPage, router]);

  function updateUser(nextUser: Analyst | null) {
    setUser(nextUser);
    setAuthStatus(nextUser ? "authenticated" : "anonymous");
    setAuthError("");
  }

  async function signOut() {
    try {
      await authApi.logout();
      setUser(null);
      setAuthStatus("anonymous");
      await router.replace(user?.is_admin ? "/admin/login" : "/login");
    } catch (error) {
      window.alert(
        error instanceof Error
          ? error.message
          : "Could not sign out. Please try again."
      );
    }
  }

  if (!router.isReady || authStatus === "loading") {
    return <LoadingScreen message="Checking your sign-in…" />;
  }

  if (authStatus === "error") {
    if (isPublicPage) {
      return (
        <AuthProvider
          value={{
            user,
            setUser: updateUser,
            serviceError: authError,
            isAdmin: Boolean(user?.is_admin),
          }}
        >
          <Component {...pageProps} />
        </AuthProvider>
      );
    }
    return (
      <div className="auth-loading auth-loading-error">
        <div>
          <span className="brand-mark">U</span>
          <h1>Can’t sign you in right now</h1>
          <p>Refresh the page and try again. If this keeps happening, contact your administrator.</p>
          <button
            className="button primary"
            type="button"
            onClick={() => {
              setAuthStatus("loading");
              setCheckAttempt((attempt) => attempt + 1);
            }}
          >
            Try again
          </button>
        </div>
      </div>
    );
  }

  if (authStatus === "anonymous" || !user) {
    if (isPublicPage) {
      return (
        <AuthProvider
          value={{
            user,
            setUser: updateUser,
            serviceError: "",
            isAdmin: Boolean(user?.is_admin),
          }}
        >
          <Component {...pageProps} />
        </AuthProvider>
      );
    }
    return <LoadingScreen message="Redirecting to sign in…" />;
  }

  if (isSignInPage) {
    return <LoadingScreen message="Opening your account…" />;
  }

  if (isPasswordResetPage) {
    return (
      <AuthProvider
        value={{
          user,
          setUser: updateUser,
          serviceError: "",
          isAdmin: user.is_admin,
        }}
      >
        <Component {...pageProps} />
      </AuthProvider>
    );
  }

  const initials = user.email
    .split("@")[0]
    .split(/[._-]/)
    .filter(Boolean)
    .slice(0, 2)
    .map((part) => part[0].toUpperCase())
    .join("");
  const isAdminPortal =
    user.is_admin &&
    (isAdminRoute || router.pathname === "/getting-started");

  return (
    <AuthProvider
      value={{
        user,
        setUser: updateUser,
        serviceError: "",
        isAdmin: user.is_admin,
      }}
    >
      <div
        className={`app-shell ${sidebarOpen ? "" : "sidebar-collapsed"}`}
      >
        <aside className="sidebar" aria-label="Primary navigation">
          <button
            className="brand"
            type="button"
            aria-label={sidebarOpen ? "Collapse sidebar" : "Expand sidebar"}
            aria-expanded={sidebarOpen}
            title={sidebarOpen ? "Collapse sidebar" : "Expand sidebar"}
            onClick={() => setSidebarOpen((open) => !open)}
          >
            <span className="brand-mark">U</span>
            <span>
              UPI <strong>Shield</strong>
            </span>
          </button>
          <button
            className="sidebar-toggle"
            type="button"
            aria-label={sidebarOpen ? "Close navigation" : "Open navigation"}
            aria-expanded={sidebarOpen}
            onClick={() => setSidebarOpen((open) => !open)}
          >
            {sidebarOpen ? "‹" : "›"}
          </button>
          <div className="workspace-label">
            {isAdminPortal ? "ADMIN PORTAL" : "USER PORTAL"}
          </div>
          <nav className="nav-list">
            {isAdminPortal ? (
              <>
                <Link
                  href="/admin"
                  className={`nav-item ${router.pathname === "/admin" ? "active" : ""}`}
                >
                  Admin overview
                </Link>
                <Link
                  href="/admin/work-items"
                  className={`nav-item ${router.pathname === "/admin/work-items" ? "active" : ""}`}
                >
                  Project status
                </Link>
                <Link
                  href="/admin/community"
                  className={`nav-item ${router.pathname === "/admin/community" ? "active" : ""}`}
                >
                  Community moderation
                </Link>
              </>
            ) : (
              <>
                <Link
                  href="/"
                  className={`nav-item ${router.pathname === "/" ? "active" : ""}`}
                >
                  Website checks
                </Link>
                <Link
                  href="/graph"
                  className={`nav-item ${router.pathname === "/graph" ? "active" : ""}`}
                >
                  Website connections
                </Link>
                <Link
                  href="/profile"
                  className={`nav-item ${router.pathname === "/profile" ? "active" : ""}`}
                >
                  My profile
                </Link>
                <Link
                  href="/getting-started"
                  className={`nav-item ${router.pathname === "/getting-started" ? "active" : ""}`}
                >
                  Getting started
                </Link>
                <Link
                  href="/download-app"
                  className={`nav-item ${router.pathname === "/download-app" ? "active" : ""}`}
                >
                  Download Android app
                </Link>
                <Link href="/about" className="nav-item">
                  About UPI Shield
                </Link>
                <Link href="/alerts" className="nav-item">
                  Scam advisories
                </Link>
                <Link href="/community" className="nav-item">
                  Feedback and reports
                </Link>
                {user.is_admin && (
                  <Link href="/admin" className="nav-item">
                    Admin portal
                  </Link>
                )}
              </>
            )}
          </nav>
          <div className="sidebar-bottom">
            <div className="system-status">
              <span className="status-dot" /> All systems ready
            </div>
            <div className="user-card">
              <div className="avatar">{initials || "A"}</div>
              <div className="user-identity">
                <strong>{user.full_name || user.email}</strong>
                <small>
                  {user.account_type === "student"
                    ? "Student account"
                    : "Working professional"}
                </small>
              </div>
            </div>
            <div className="account-actions">
              <button type="button" onClick={signOut}>
                Sign out
              </button>
              <button type="button" onClick={signOut}>
                Switch account
              </button>
            </div>
            <div className="sidebar-policy-links">
              <Link href="/terms">Terms</Link>
              <Link href="/privacy">Privacy</Link>
            </div>
          </div>
        </aside>
        <main className="main-content">
          <Component {...pageProps} />
        </main>
      </div>
    </AuthProvider>
  );
}

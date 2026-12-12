import { useState, type ReactNode } from "react";
import type { AuthUser } from "../api/auth";
import type { AppRoute } from "../navigation/routes";
import { AppLink } from "./AppLink";
import { Button, PageContainer } from "./ui";

type SessionStatus = "checking" | "authenticated" | "anonymous" | "error";

interface AppLayoutProps {
  children: ReactNode;
  route: AppRoute;
  sessionStatus: SessionStatus;
  user: AuthUser | null;
  navigate: (to: string) => void;
  onLogout: () => void;
}

const privateNavigation = [
  { label: "Overview", to: "/dashboard" },
  { label: "Analyze", to: "/analyze" },
  { label: "Investigation History", to: "/history" },
  { label: "Account", to: "/account" },
] as const;

function isCurrentRoute(route: AppRoute, destination: string): boolean {
  if (destination === "/history") {
    return route.name === "history" || route.name === "history-detail";
  }
  if (destination === "/analyze") return route.name === "analyze";
  return route.name === destination.slice(1);
}

function BrandMark() {
  return (
    <span className="brand-mark" aria-hidden="true">
      <svg viewBox="0 0 24 24" fill="none">
        <path
          d="M12 3.5 19 6v5.6c0 4.2-2.8 7.4-7 9-4.2-1.6-7-4.8-7-9V6l7-2.5Z"
          stroke="currentColor"
          strokeWidth="1.6"
          strokeLinejoin="round"
        />
        <path
          d="m9.2 12.1 1.8 1.8 3.9-4.1"
          stroke="currentColor"
          strokeWidth="1.6"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </svg>
    </span>
  );
}

export function AppLayout({
  children,
  route,
  sessionStatus,
  user,
  navigate,
  onLogout,
}: AppLayoutProps) {
  const sessionLabel =
    sessionStatus === "authenticated"
      ? user?.username ?? "Signed in"
      : sessionStatus === "checking"
        ? "Checking session"
        : sessionStatus === "error"
          ? "Session unavailable"
          : "Public analysis";
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  function closeMobileMenu() {
    setMobileMenuOpen(false);
  }

  return (
    <div className="app-shell">
      <a className="skip-link" href="#main-content">
        Skip to main content
      </a>
      <header className="app-header">
        <div className="page-container app-header__inner">
          <AppLink
            to={user ? "/dashboard" : "/analyze"}
            navigate={navigate}
            className="brand-link"
            ariaLabel="PHISHPRINT home"
          >
            <BrandMark />
            <span className="brand-wordmark">PHISHPRINT</span>
          </AppLink>

          <nav
            aria-label="Primary navigation"
            className={`app-nav${mobileMenuOpen ? " app-nav--open" : ""}`}
            id="primary-navigation"
            onClick={closeMobileMenu}
          >
            {user
              ? (
                  <>
                    {route.name === "analyze" && (
                      <a
                        className="app-nav__link"
                        href="#how-it-works"
                        onClick={() => setMobileMenuOpen(false)}
                      >
                        How it works
                      </a>
                    )}
                    {privateNavigation.map((item) => (
                      <AppLink
                        key={item.to}
                        to={item.to}
                        navigate={navigate}
                        className="app-nav__link"
                        current={isCurrentRoute(route, item.to)}
                      >
                        {item.label}
                      </AppLink>
                    ))}
                  </>
                )
              : (
                  <>
                    <AppLink
                      to="/analyze"
                      navigate={navigate}
                      className="app-nav__link"
                      current={route.name === "analyze"}
                    >
                      Public Scanner
                    </AppLink>
                    {route.name === "analyze" && (
                      <>
                        <a
                          className="app-nav__link"
                          href="#how-it-works"
                          onClick={() => setMobileMenuOpen(false)}
                        >
                          How it works
                        </a>
                        <a
                          className="app-nav__link"
                          href="#security"
                          onClick={() => setMobileMenuOpen(false)}
                        >
                          Security
                        </a>
                      </>
                    )}
                    <AppLink
                      to="/login"
                      navigate={navigate}
                      className="app-nav__link"
                      current={route.name === "login"}
                    >
                      Sign in
                    </AppLink>
                    <AppLink
                      to="/register"
                      navigate={navigate}
                      className="app-nav__link app-nav__link--cta"
                      current={route.name === "register"}
                    >
                      Create account
                    </AppLink>
                  </>
                )}
          </nav>

          <button
            aria-controls="primary-navigation"
            aria-expanded={mobileMenuOpen}
            aria-label={mobileMenuOpen ? "Close navigation" : "Open navigation"}
            className="mobile-menu-toggle"
            onClick={() => setMobileMenuOpen((open) => !open)}
            type="button"
          >
            <svg aria-hidden="true" viewBox="0 0 24 24" fill="none">
                {mobileMenuOpen ? (
                  <path
                    d="m6 6 12 12M18 6 6 18"
                    stroke="currentColor"
                    strokeWidth="1.8"
                    strokeLinecap="round"
                  />
                ) : (
                  <path
                    d="M4 7h16M4 12h16M4 17h16"
                    stroke="currentColor"
                    strokeWidth="1.8"
                    strokeLinecap="round"
                  />
                )}
            </svg>
          </button>

          <div className="app-header__session">
            <span className="session-label">{sessionLabel}</span>
            {user && (
              <Button onClick={onLogout} type="button" variant="quiet">
                Sign out
              </Button>
            )}
          </div>
        </div>
      </header>

      {children}

      <footer className="app-footer">
        <PageContainer as="div" className="app-footer__inner">
          <span>PHISHPRINT · Explainable URL investigation</span>
          <span>Low detected risk is not a guarantee of safety.</span>
        </PageContainer>
      </footer>
    </div>
  );
}

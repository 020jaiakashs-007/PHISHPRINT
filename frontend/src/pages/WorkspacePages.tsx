import { useEffect, useState } from "react";
import type { AuthUser } from "../api/auth";
import {
  getAnalysisHistory,
  HistoryApiError,
} from "../api/history";
import type { AnalysisHistorySummary } from "../api/history";
import type { AppRoute } from "../navigation/routes";
import { AppLink } from "../components/AppLink";
import {
  Button,
  EmptyState,
  ErrorState,
  LoadingState,
  PageContainer,
  PageHeading,
} from "../components/ui";
import {
  AnalysisHistoryPage,
  InvestigationDetailPage,
} from "./HistoryPages";

type DashboardState =
  | { status: "loading" }
  | { status: "error"; message: string }
  | { status: "loaded"; data: DashboardData };

interface DashboardDistribution {
  label: string;
  count: number;
  style: "low" | "medium" | "high" | "inconclusive";
}

interface DashboardData {
  total: number;
  recent: AnalysisHistorySummary[];
  distribution: DashboardDistribution[];
}

const DASHBOARD_RECENT_LIMIT = 5;
const DISTRIBUTION_COLORS: Record<DashboardDistribution["style"], string> = {
  low: "#69c96f",
  medium: "#d7bd61",
  high: "#ff625b",
  inconclusive: "#36d9e8",
};

async function loadDashboardData(): Promise<DashboardData> {
  const [recent, lowRisk, mediumRisk, highRisk, inconclusive] =
    await Promise.all([
    getAnalysisHistory(DASHBOARD_RECENT_LIMIT, 0),
    getAnalysisHistory(1, 0, {
      risk_classification: "LOW RISK",
      analysis_status: "completed",
    }),
    getAnalysisHistory(1, 0, {
      risk_classification: "MEDIUM RISK",
      analysis_status: "completed",
    }),
    getAnalysisHistory(1, 0, {
      risk_classification: "HIGH RISK",
      analysis_status: "completed",
    }),
    getAnalysisHistory(1, 0, { analysis_status: "inconclusive" }),
  ]);

  return {
    total: recent.total,
    recent: recent.items,
    distribution: [
      { label: "Low risk", style: "low", count: lowRisk.total },
      { label: "Medium risk", style: "medium", count: mediumRisk.total },
      { label: "High risk", style: "high", count: highRisk.total },
      {
        label: "Inconclusive",
        style: "inconclusive",
        count: inconclusive.total,
      },
    ],
  };
}

function dashboardErrorMessage(error: unknown): string {
  return error instanceof HistoryApiError
    ? error.message
    : "The dashboard could not be loaded.";
}

function formatDate(value: string): string {
  return new Date(value).toLocaleString();
}

function AccountSummary({
  user,
  showId = false,
}: {
  user: AuthUser;
  showId?: boolean;
}) {
  return (
    <section className="account-card" aria-label="Account details">
      <dl className="account-list">
        <div>
          <dt>Username</dt>
          <dd>{user.username}</dd>
        </div>
        {showId && (
          <div>
            <dt>Account ID</dt>
            <dd className="font-mono break-all">{user.id}</dd>
          </div>
        )}
        <div>
          <dt>Created</dt>
          <dd>{formatDate(user.created_at)}</dd>
        </div>
        <div>
          <dt>Account status</dt>
          <dd>{user.disabled ? "Disabled" : "Active"}</dd>
        </div>
      </dl>
    </section>
  );
}

function DashboardPage({
  user,
  navigate,
}: {
  user: AuthUser;
  navigate: (to: string) => void;
}) {
  const [reloadKey, setReloadKey] = useState(0);
  const [state, setState] = useState<DashboardState>({ status: "loading" });

  useEffect(() => {
    let active = true;
    setState({ status: "loading" });
    void loadDashboardData()
      .then((data) => {
        if (active) setState({ status: "loaded", data });
      })
      .catch((error: unknown) => {
        if (active) {
          setState({ status: "error", message: dashboardErrorMessage(error) });
        }
      });
    return () => {
      active = false;
    };
  }, [reloadKey]);

  return (
    <PageContainer className="workspace-page" id="main-content">
      <PageHeading
        eyebrow="Command centre"
        title={`Welcome, ${user.username}`}
        description="A focused workspace for URL investigations and evidence review."
      />

      <nav aria-label="Dashboard quick links" className="dashboard-actions">
        <AppLink
          to="/analyze"
          navigate={navigate}
          className="ui-button ui-button--primary"
        >
          Analyze a URL
        </AppLink>
        <AppLink
          to="/history"
          navigate={navigate}
          className="ui-button ui-button--secondary"
        >
          Analysis history
        </AppLink>
      </nav>

      {state.status === "loading" && (
        <LoadingState label="Loading your dashboard…" />
      )}
      {state.status === "error" && (
        <ErrorState
          title="Dashboard data could not be loaded"
          message={state.message}
          onRetry={() => setReloadKey((key) => key + 1)}
        />
      )}
      {state.status === "loaded" && (
        <div className="dashboard-overview">
          <section
            aria-label="Total saved investigations"
            className="dashboard-card dashboard-total"
          >
            <p className="dashboard-card__eyebrow">
              Total saved investigations
            </p>
            <strong>{state.data.total}</strong>
            <AppLink to="/history" navigate={navigate}>
              Browse history
            </AppLink>
          </section>

          <section
            aria-label="Risk distribution"
            className="dashboard-card dashboard-distribution"
          >
            <div className="dashboard-card__heading">
              <h2>Risk distribution</h2>
              <span>{state.data.total} saved</span>
            </div>
            <div className="dashboard-distribution__layout">
              <figure
                className="distribution-chart"
                role="img"
                aria-label={`Risk distribution across ${state.data.total} saved investigations`}
              >
                <svg viewBox="0 0 100 100" aria-hidden="true">
                  <circle className="distribution-chart__track" cx="50" cy="50" r="37" />
                  {(() => {
                    const circumference = 2 * Math.PI * 37;
                    let offset = 0;
                    return state.data.distribution.map((item) => {
                      const length =
                        state.data.total > 0
                          ? (item.count / state.data.total) * circumference
                          : 0;
                      const dashOffset = -offset;
                      offset += length;
                      return (
                        <circle
                          className="distribution-chart__segment"
                          cx="50"
                          cy="50"
                          key={item.style}
                          r="37"
                          stroke={DISTRIBUTION_COLORS[item.style]}
                          strokeDasharray={`${length} ${circumference}`}
                          strokeDashoffset={dashOffset}
                        />
                      );
                    });
                  })()}
                </svg>
                <figcaption>
                  <strong>{state.data.total}</strong>
                  <span>records</span>
                </figcaption>
              </figure>
              <ul>
                {state.data.distribution.map((item) => (
                  <li key={item.style}>
                    <span
                      aria-hidden="true"
                      className={`distribution-legend__swatch distribution-legend__swatch--${item.style}`}
                    />
                    <span className="dashboard-distribution__name">{item.label}</span>
                    <strong>{item.count}</strong>
                  </li>
                ))}
              </ul>
            </div>
            <p className="dashboard-card__note">
              Completed analyses use their risk classification; inconclusive
              analyses are counted separately.
            </p>
          </section>
        </div>
      )}

      <div
        className={`dashboard-content${state.status === "loaded" ? "" : " dashboard-content--account-only"}`}
      >
        {state.status === "loaded" && (
          <section
              aria-label="Recent investigations"
              className="dashboard-card dashboard-recent"
            >
              <div className="dashboard-card__heading">
                <h2>Recent investigations</h2>
                <AppLink to="/history" navigate={navigate}>
                  View all
                </AppLink>
              </div>
              {state.data.recent.length > 0 ? (
                <ul>
                  {state.data.recent.map((record) => (
                    <li
                      className="dashboard-recent__item"
                      key={record.analysis_id}
                    >
                      <div>
                        <p className="dashboard-recent__classification">
                          {record.analysis_status === "inconclusive"
                            ? "Inconclusive"
                            : record.risk_classification}
                        </p>
                        <p className="dashboard-recent__date">
                          {formatDate(record.analyzed_at)}
                        </p>
                      </div>
                      <div className="dashboard-recent__assessment">
                        <strong>{record.risk_score.toFixed(2)}</strong>
                        <AppLink
                          to={`/history/${encodeURIComponent(record.analysis_id)}`}
                          navigate={navigate}
                        >
                          Details
                        </AppLink>
                      </div>
                    </li>
                  ))}
                </ul>
              ) : (
                <EmptyState
                  title="No investigations yet"
                  message="Your saved URL analyses will appear here."
                  action={
                    <AppLink
                      to="/analyze"
                      navigate={navigate}
                      className="ui-button ui-button--primary"
                    >
                      Analyze a URL
                    </AppLink>
                  }
                />
              )}
          </section>
        )}

        <section aria-label="Account summary" className="dashboard-account">
          <div className="dashboard-card__heading">
            <h2>Account</h2>
            <AppLink to="/account" navigate={navigate}>
              Account details
            </AppLink>
          </div>
          <AccountSummary user={user} />
        </section>
      </div>
    </PageContainer>
  );
}

export function WorkspacePage({
  route,
  user,
  navigate,
  onLogout,
}: {
  route: AppRoute;
  user: AuthUser;
  navigate: (to: string) => void;
  onLogout: () => void;
}) {
  if (route.name === "account") {
    return (
      <PageContainer className="workspace-page" id="main-content">
        <PageHeading
          eyebrow="Account and security"
          title="Account"
          description="Account details returned by your authenticated PHISHPRINT session."
        />
        <AccountSummary user={user} showId />
        <div className="account-security-layout">
          <section className="account-security-card">
            <p className="history-section-label">Session security</p>
            <h2>Server-managed access</h2>
            <p>
              Your session is managed by PHISHPRINT. Authentication tokens and
              password data are not stored in browser storage or shown here.
            </p>
            <p>
              Account details reflect the authenticated session and do not
              expose session credentials.
            </p>
          </section>
          <section className="account-security-card account-signout-card">
            <p className="history-section-label">Account access</p>
            <h2>End this session</h2>
            <p>Sign out of your current PHISHPRINT workspace session.</p>
            <Button onClick={onLogout} type="button" variant="secondary">
              Sign out
            </Button>
          </section>
        </div>
      </PageContainer>
    );
  }

  if (route.name === "dashboard") {
    return <DashboardPage user={user} navigate={navigate} />;
  }

  if (route.name === "history") {
    return <AnalysisHistoryPage navigate={navigate} />;
  }

  if (route.name === "history-detail") {
    return (
      <InvestigationDetailPage
        analysisId={route.analysisId}
        navigate={navigate}
      />
    );
  }

  return null;
}

export function NotFoundPage({
  pathname,
  navigate,
}: {
  pathname: string;
  navigate: (to: string) => void;
}) {
  return (
    <PageContainer className="workspace-page" id="main-content">
      <PageHeading
        eyebrow="Route unavailable"
        title="Page not found"
        description={`No PHISHPRINT screen is registered for ${pathname}.`}
      />
      <EmptyState
        title="Return to the investigation workspace"
        message="Choose a known PHISHPRINT destination to continue."
        action={
          <AppLink
            to="/analyze"
            navigate={navigate}
            className="ui-button ui-button--primary"
          >
            Open URL analysis
          </AppLink>
        }
      />
    </PageContainer>
  );
}

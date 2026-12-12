import { useEffect, useState } from "react";
import {
  deleteAnalysisHistory,
  getAnalysisHistory,
  getAnalysisHistoryDetail,
  HISTORY_PAGE_SIZE,
  HistoryApiError,
} from "../api/history";
import type {
  AnalysisHistoryFilters,
  AnalysisHistoryDetail,
  AnalysisHistorySummary,
} from "../api/history";
import { AppLink } from "../components/AppLink";
import {
  Button,
  EmptyState,
  ErrorState,
  LoadingState,
  PageContainer,
  PageHeading,
} from "../components/ui";

type LoadState<T> =
  | { status: "loading" }
  | { status: "error"; message: string }
  | { status: "loaded"; data: T };

function errorMessage(error: unknown): string {
  return error instanceof HistoryApiError
    ? error.message
    : "The history request could not be completed.";
}

function formatDate(value: string): string {
  return new Date(value).toLocaleString();
}

function dateInputValue(value: string): string {
  const date = new Date(value);
  const year = date.getFullYear();
  const month = String(date.getMonth() + 1).padStart(2, "0");
  const day = String(date.getDate()).padStart(2, "0");
  return `${year}-${month}-${day}`;
}

function displaySubmittedUrl(value: string): string {
  try {
    const url = new URL(value);
    const hasHiddenParts = Boolean(url.search || url.hash);
    url.username = "";
    url.password = "";
    url.search = "";
    url.hash = "";
    return `${url.toString()}${hasHiddenParts ? " [query and fragment hidden]" : ""}`;
  } catch {
    return "Submitted URL unavailable";
  }
}

function verdictClass(verdict: AnalysisHistorySummary["verdict"]): string {
  if (verdict === "LOW RISK") return "history-verdict--low";
  if (verdict === "HIGH RISK") return "history-verdict--high";
  return "history-verdict--neutral";
}

function scoreBarClass(verdict: AnalysisHistorySummary["verdict"]): string {
  if (verdict === "LOW RISK") return "history-score-bar__fill--low";
  if (verdict === "HIGH RISK") return "history-score-bar__fill--high";
  return "history-score-bar__fill--neutral";
}

function riskFilter(value: string): AnalysisHistoryFilters["risk_classification"] {
  if (
    value === "LOW RISK" ||
    value === "MEDIUM RISK" ||
    value === "HIGH RISK"
  ) {
    return value;
  }
  return undefined;
}

function statusFilter(value: string): AnalysisHistoryFilters["analysis_status"] {
  if (value === "completed" || value === "inconclusive") return value;
  return undefined;
}

function HistoryRecord({
  record,
  navigate,
  isConfirming,
  isDeleting,
  isDeletingAny,
  onRequestDelete,
  onCancelDelete,
  onConfirmDelete,
}: {
  record: AnalysisHistorySummary;
  navigate: (to: string) => void;
  isConfirming: boolean;
  isDeleting: boolean;
  isDeletingAny: boolean;
  onRequestDelete: () => void;
  onCancelDelete: () => void;
  onConfirmDelete: () => void;
}) {
  return (
    <article className="history-record">
      <div className="history-record__main">
        <p className="history-record__date">{formatDate(record.analyzed_at)}</p>
        <p className="history-record__url">
          {displaySubmittedUrl(record.submitted_url)}
        </p>
      </div>
      <div className="history-record__assessment">
        <span className="history-record__label">Risk classification</span>
        <span
          className={`history-verdict ${verdictClass(record.risk_classification)}`}
        >
          {record.risk_classification}
        </span>
        <span className="history-record__verdict">
          Verdict: {record.verdict}
        </span>
        <span className="history-record__score">
          {record.risk_score.toFixed(2)} <span>/ 100</span>
        </span>
        <span className={`history-status history-status--${record.analysis_status}`}>
          {record.analysis_status === "completed" ? "Completed" : "Inconclusive"}
        </span>
      </div>
      <div className="history-record__actions">
        <AppLink
          className="ui-button ui-button--secondary"
          to={`/history/${encodeURIComponent(record.analysis_id)}`}
          navigate={navigate}
        >
          View investigation
        </AppLink>
        <Button
          disabled={isDeletingAny}
          onClick={onRequestDelete}
          variant="quiet"
        >
          Delete
        </Button>
      </div>
      {isConfirming && (
        <div
          aria-label="Confirm deletion"
          className="history-delete-confirm"
          role="group"
        >
          <p>Delete this saved analysis? This cannot be undone.</p>
          <div className="history-delete-confirm__actions">
            <Button
              disabled={isDeletingAny}
              onClick={onCancelDelete}
              variant="quiet"
            >
              Cancel
            </Button>
            <Button
              disabled={isDeletingAny}
              onClick={onConfirmDelete}
              variant="secondary"
            >
              {isDeleting ? "Deleting…" : "Confirm delete"}
            </Button>
          </div>
        </div>
      )}
    </article>
  );
}

export function AnalysisHistoryPage({
  navigate,
}: {
  navigate: (to: string) => void;
}) {
  const [offset, setOffset] = useState(0);
  const [reloadKey, setReloadKey] = useState(0);
  const [filters, setFilters] = useState<AnalysisHistoryFilters>({});
  const [search, setSearch] = useState("");
  const [fromDate, setFromDate] = useState("");
  const [throughDate, setThroughDate] = useState("");
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const [deleteError, setDeleteError] = useState<string | null>(null);
  const [state, setState] = useState<LoadState<Awaited<ReturnType<typeof getAnalysisHistory>>>>({
    status: "loading",
  });

  useEffect(() => {
    let active = true;
    setState({ status: "loading" });
    void getAnalysisHistory(HISTORY_PAGE_SIZE, offset, filters)
      .then((data) => {
        if (active) setState({ status: "loaded", data });
      })
      .catch((error: unknown) => {
        if (active) setState({ status: "error", message: errorMessage(error) });
      });
    return () => {
      active = false;
    };
  }, [filters, offset, reloadKey]);

  const title = (
    <PageHeading
      eyebrow="Investigations"
      title="Analysis history"
      description="Review saved investigations associated with your account."
    />
  );

  if (state.status === "loading") {
    return (
      <PageContainer className="workspace-page" id="main-content">
        {title}
        <LoadingState label="Loading saved investigations…" />
      </PageContainer>
    );
  }

  if (state.status === "error") {
    return (
      <PageContainer className="workspace-page" id="main-content">
        {title}
        <ErrorState
          title="History could not be loaded"
          message={state.message}
          onRetry={() => setReloadKey((key) => key + 1)}
        />
      </PageContainer>
    );
  }

  async function confirmDelete(record: AnalysisHistorySummary) {
    setDeletingId(record.analysis_id);
    setDeleteError(null);
    try {
      await deleteAnalysisHistory(record.analysis_id);
      setConfirmDeleteId(null);
      if (
        state.status === "loaded" &&
        state.data.total - 1 <= offset &&
        offset > 0
      ) {
        setOffset(offset - state.data.limit);
      } else {
        setReloadKey((key) => key + 1);
      }
    } catch (error) {
      setDeleteError(errorMessage(error));
    } finally {
      setDeletingId(null);
    }
  }

  const { items, total, limit } = state.data;
  const pageNumber = Math.floor(offset / limit) + 1;
  const pageCount = Math.max(1, Math.ceil(total / limit));
  const hasLocalFilters = Boolean(search.trim() || fromDate || throughDate);
  const hasFilters = Boolean(
    filters.risk_classification ||
      filters.analysis_status ||
      hasLocalFilters,
  );
  const normalizedSearch = search.trim().toLocaleLowerCase();
  const visibleItems = items.filter((record) => {
    const recordDate = dateInputValue(record.analyzed_at);
    const matchesSearch =
      !normalizedSearch ||
      displaySubmittedUrl(record.submitted_url)
        .toLocaleLowerCase()
        .includes(normalizedSearch);
    return (
      matchesSearch &&
      (!fromDate || recordDate >= fromDate) &&
      (!throughDate || recordDate <= throughDate)
    );
  });

  return (
    <PageContainer className="workspace-page" id="main-content">
      {title}
      <div aria-label="Filter analysis history" className="history-filters">
        <label className="history-filter history-filter--search">
          <span>Search this page</span>
          <input
            type="search"
            value={search}
            placeholder="Search URL or hostname"
            onChange={(event) => setSearch(event.target.value)}
          />
        </label>
        <label className="history-filter">
          <span>Risk classification</span>
          <select
            value={filters.risk_classification ?? ""}
            onChange={(event) => {
              const riskClassification = riskFilter(event.target.value);
              setOffset(0);
              setFilters((current) => ({
                ...current,
                risk_classification: riskClassification,
              }));
            }}
          >
            <option value="">All classifications</option>
            <option value="LOW RISK">Low risk</option>
            <option value="MEDIUM RISK">Medium risk</option>
            <option value="HIGH RISK">High risk</option>
          </select>
        </label>
        <label className="history-filter">
          <span>Analysis status</span>
          <select
            value={filters.analysis_status ?? ""}
            onChange={(event) => {
              const analysisStatus = statusFilter(event.target.value);
              setOffset(0);
              setFilters((current) => ({
                ...current,
                analysis_status: analysisStatus,
              }));
            }}
          >
            <option value="">All statuses</option>
            <option value="completed">Completed</option>
            <option value="inconclusive">Inconclusive</option>
          </select>
        </label>
        <label className="history-filter">
          <span>From date</span>
          <input
            type="date"
            value={fromDate}
            onChange={(event) => setFromDate(event.target.value)}
          />
        </label>
        <label className="history-filter">
          <span>Through date</span>
          <input
            type="date"
            value={throughDate}
            onChange={(event) => setThroughDate(event.target.value)}
          />
        </label>
      </div>
      {hasLocalFilters && (
        <p className="history-local-filter-note">
          Search and date filters apply to the currently loaded page.
        </p>
      )}
      {visibleItems.length === 0 ? (
        <EmptyState
          title={
            hasFilters
              ? "No investigations match these filters"
              : "No saved investigations yet"
          }
          message={
            hasFilters
              ? "Change or clear the selected filters to see other saved investigations."
              : "Analyses you run while signed in will appear here."
          }
          action={
            hasFilters ? (
              <Button
                onClick={() => {
                  setOffset(0);
                  setFilters({});
                  setSearch("");
                  setFromDate("");
                  setThroughDate("");
                }}
                variant="secondary"
              >
                Clear filters
              </Button>
            ) : (
              <AppLink
                to="/analyze"
                navigate={navigate}
                className="ui-button ui-button--primary"
              >
                Analyze a URL
              </AppLink>
            )
          }
        />
      ) : (
        <>
          {deleteError && (
            <p className="history-delete-error" role="alert">
              {deleteError}
            </p>
          )}
          <section aria-label="Saved investigations" className="history-list">
            {visibleItems.map((record) => {
              const isDeleting = deletingId === record.analysis_id;
              return (
                <HistoryRecord
                  key={record.analysis_id}
                  record={record}
                  navigate={navigate}
                  isConfirming={confirmDeleteId === record.analysis_id}
                  isDeleting={isDeleting}
                  isDeletingAny={deletingId !== null}
                  onRequestDelete={() => {
                    setDeleteError(null);
                    setConfirmDeleteId(record.analysis_id);
                  }}
                  onCancelDelete={() => setConfirmDeleteId(null)}
                  onConfirmDelete={() => void confirmDelete(record)}
                />
              );
            })}
          </section>
        </>
      )}
      {total > 0 && (
        <nav
          aria-label="Analysis history pagination"
          className="history-pagination"
        >
          <span>
            Page {pageNumber} of {pageCount} · {total} investigation
            {total === 1 ? "" : "s"}
          </span>
          <div className="history-pagination__actions">
            <Button
              disabled={offset === 0}
              onClick={() => setOffset(Math.max(0, offset - limit))}
              variant="secondary"
            >
              Previous
            </Button>
            <Button
              disabled={offset + limit >= total}
              onClick={() => setOffset(offset + limit)}
              variant="secondary"
            >
              Next
            </Button>
          </div>
        </nav>
      )}
    </PageContainer>
  );
}

function EngineCheck({
  check,
}: {
  check: AnalysisHistoryDetail["engine_checks"][number];
}) {
  const engineName =
    check.engine === "domain_intelligence"
      ? "Domain intelligence"
      : "URL obfuscation";
  const status =
    check.status === "unavailable"
      ? `Unavailable${check.error_type ? ` · ${check.error_type}` : ""}`
      : check.status === "completed_with_findings"
        ? `${check.finding_count} finding${check.finding_count === 1 ? "" : "s"}`
        : "Completed · no findings";

  return (
    <li className={`history-engine history-engine--${check.status}`}>
      <span className="history-engine__name">{engineName}</span>
      <span className="history-engine__status">
        <span aria-hidden="true" />
        {status}
      </span>
    </li>
  );
}

function RiskSymbol({ verdict }: { verdict: AnalysisHistoryDetail["verdict"] }) {
  if (verdict === "HIGH RISK") {
    return (
      <span className="report-risk-symbol" aria-hidden="true">
        <svg viewBox="0 0 48 48" fill="none">
          <path d="M24 5 44 41H4L24 5Z" fill="currentColor" />
          <path d="M24 17v11m0 6h.02" stroke="#080B0D" strokeWidth="3.5" strokeLinecap="round" />
        </svg>
      </span>
    );
  }
  if (verdict === "LOW RISK") {
    return (
      <span className="report-risk-symbol" aria-hidden="true">
        <svg viewBox="0 0 48 48" fill="none">
          <path d="m24 4 17 6v13.5c0 10.1-6.8 17.6-17 21.5C13.8 41.1 7 33.6 7 23.5V10l17-6Z" fill="currentColor" />
          <path d="m16 24 5.2 5.2L33 17.5" stroke="#080B0D" strokeWidth="3.2" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
      </span>
    );
  }
  return (
    <span className="report-risk-symbol report-risk-symbol--neutral" aria-hidden="true">
      {verdict === "INCONCLUSIVE" ? "?" : "!"}
    </span>
  );
}

export function InvestigationDetailPage({
  analysisId,
  navigate,
}: {
  analysisId: string;
  navigate: (to: string) => void;
}) {
  const [reloadKey, setReloadKey] = useState(0);
  const [state, setState] = useState<LoadState<AnalysisHistoryDetail>>({
    status: "loading",
  });

  useEffect(() => {
    let active = true;
    setState({ status: "loading" });
    void getAnalysisHistoryDetail(analysisId)
      .then((data) => {
        if (active) setState({ status: "loaded", data });
      })
      .catch((error: unknown) => {
        if (active) setState({ status: "error", message: errorMessage(error) });
      });
    return () => {
      active = false;
    };
  }, [analysisId, reloadKey]);

  if (state.status === "loading") {
    return (
      <PageContainer className="workspace-page" id="main-content">
        <PageHeading
          eyebrow="Investigation record"
          title="Analysis details"
          description="Review the saved assessment and its supporting evidence."
        />
        <LoadingState label="Loading investigation details…" />
      </PageContainer>
    );
  }

  if (state.status === "error") {
    return (
      <PageContainer className="workspace-page" id="main-content">
        <PageHeading
          eyebrow="Investigation record"
          title="Analysis details"
          description="Review the saved assessment and its supporting evidence."
        />
        <ErrorState
          title="Investigation could not be loaded"
          message={state.message}
          onRetry={() => setReloadKey((key) => key + 1)}
        />
        <AppLink
          className="ui-button ui-button--quiet mt-5"
          to="/history"
          navigate={navigate}
        >
          Back to history
        </AppLink>
      </PageContainer>
    );
  }

  const detail = state.data;
  return (
    <PageContainer className="workspace-page" id="main-content">
      <header className="report-header">
        <AppLink
          className="report-back-link"
          to="/history"
          navigate={navigate}
        >
          <span aria-hidden="true">←</span> Investigation history
        </AppLink>
        <div className="report-header__meta">
          <span>Investigation report</span>
          <code>{detail.analysis_id}</code>
          <time dateTime={detail.analyzed_at}>{formatDate(detail.analyzed_at)}</time>
          <button className="ui-button ui-button--secondary report-print" onClick={() => window.print()} type="button">
            Print report
          </button>
        </div>
      </header>

      <div className="report-title">
        <div>
          <p className="history-section-label">Saved investigation</p>
          <h1>Analysis details</h1>
        </div>
        <p className="report-title__url">{displaySubmittedUrl(detail.submitted_url)}</p>
      </div>

      <section
        aria-label="Risk assessment"
        className={`history-detail-card report-verdict report-verdict--${detail.verdict.toLowerCase().replaceAll(" ", "-")}`}
      >
        <div className="history-detail-card__summary">
          <RiskSymbol verdict={detail.verdict} />
          <div className="report-verdict__copy">
            <p className="history-section-label">
              {detail.analysis_status === "inconclusive"
                ? "Provisional risk classification"
                : "Risk classification"}
            </p>
            <p className={`history-detail-card__verdict ${verdictClass(detail.verdict)}`}>
              {detail.risk_classification}
            </p>
            <p className="history-detail-card__note">
              Final verdict: {detail.verdict}
            </p>
            {detail.analysis_status === "inconclusive" && (
              <p className="history-detail-card__note">
                The assessment is inconclusive; its score is provisional.
              </p>
            )}
          </div>
          <div className="history-detail-card__score report-verdict__score">
            <strong>{detail.risk_score.toFixed(2)}</strong>
            <span>/ 100</span>
            <small>Risk score</small>
          </div>
        </div>
        <div
          aria-label={`Risk score ${detail.risk_score} out of 100`}
          className="history-score-bar report-score-bar"
          role="img"
        >
          <span
            className={scoreBarClass(detail.verdict)}
            style={{ width: `${detail.risk_score}%` }}
          />
        </div>
      </section>

      <section className="report-metrics" aria-label="Investigation metrics">
        <div>
          <span>Risk score</span>
          <strong>{detail.risk_score.toFixed(2)}<small> / 100</small></strong>
        </div>
        <div>
          <span>Analysis confidence</span>
          <strong>{detail.confidence_score.toFixed(1)}<small> / 100 · {detail.confidence_level}</small></strong>
        </div>
        <div>
          <span>Findings</span>
          <strong>{detail.findings.length}</strong>
        </div>
        <div>
          <span>Completion</span>
          <strong className="report-metrics__status">{detail.analysis_status === "completed" ? "Completed" : "Inconclusive"}</strong>
        </div>
      </section>

      <div className="history-detail-grid">
        <section className="history-panel report-panel">
          <p className="history-section-label">Signal quality</p>
          <h2>Analysis confidence</h2>
          <p className="history-confidence">
            {detail.confidence_level}
            <span>{detail.confidence_score.toFixed(1)} / 100</span>
          </p>
          <p className="history-panel__note">
            Confidence describes analysis coverage and evidence reliability; it
            is not a probability of maliciousness.
          </p>
        </section>

        <section className="history-panel report-panel report-engine-panel">
          <p className="history-section-label">Execution</p>
          <h2>Security engine status</h2>
          {detail.engine_checks.length > 0 ? (
            <ul className="history-engine-list">
              {detail.engine_checks.map((check) => (
                <EngineCheck key={check.engine} check={check} />
              ))}
            </ul>
          ) : (
            <p className="history-panel__note">No engine status was supplied.</p>
          )}
        </section>
      </div>

      <section className="history-panel history-panel--spaced report-panel">
        <div className="history-panel__heading">
          <div>
            <p className="history-section-label">Evidence review</p>
            <h2>Findings and evidence</h2>
          </div>
          <span>{detail.findings.length} reported</span>
        </div>
        {detail.findings.length > 0 ? (
          <div className="history-findings">
            {detail.findings.map((finding) => (
              <article
                className="history-finding"
                key={`${finding.position}-${finding.rule_id}`}
              >
                <div className="history-finding__heading">
                  <div>
                    <h3>{finding.title}</h3>
                    <p className="history-finding__rule">
                      {finding.rule_id} · {finding.category}
                    </p>
                  </div>
                  <span className={`history-severity history-severity--${finding.severity}`}>
                    {finding.severity}
                  </span>
                </div>
                <p className="history-finding__description">
                  {finding.description}
                </p>
                <details className="report-evidence">
                  <summary>Evidence details <span>{finding.evidence.length} item{finding.evidence.length === 1 ? "" : "s"}</span></summary>
                  {finding.evidence.length > 0 ? (
                    <ul className="history-evidence">
                      {finding.evidence.map((evidence, index) => (
                        <li key={`${finding.position}-evidence-${index}`}>
                          {evidence}
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <p className="history-panel__note">
                      No supporting evidence was supplied.
                    </p>
                  )}
                </details>
                <dl className="report-indicators">
                  <div><dt>Rule</dt><dd>{finding.rule_id}</dd></div>
                  <div><dt>Source</dt><dd>{finding.source_engines.map((engine) => engine === "domain_intelligence" ? "Domain intelligence" : "URL obfuscation").join(", ")}</dd></div>
                  <div><dt>Finding confidence</dt><dd>{(finding.confidence * 100).toFixed(0)}%</dd></div>
                  <div><dt>Score contribution</dt><dd>{finding.score_contribution.toFixed(2)}</dd></div>
                </dl>
                <p className="history-finding__action">
                  <strong>Recommended action: </strong>
                  {finding.recommended_action}
                </p>
              </article>
            ))}
          </div>
        ) : (
          <p className="history-panel__note">
            No findings were reported. This is not proof that the URL is safe.
          </p>
        )}
      </section>

      <div className="history-detail-grid history-detail-grid--spaced">
        <section className="history-panel report-panel report-actions-panel">
          <p className="history-section-label">Response guidance</p>
          <h2>Recommended actions</h2>
          {detail.recommended_actions.length > 0 ? (
            <ul className="history-text-list">
              {detail.recommended_actions.map((action, index) => (
                <li key={`action-${index}`}>{action}</li>
              ))}
            </ul>
          ) : (
            <p className="history-panel__note">
              No recommended actions were supplied.
            </p>
          )}
        </section>
        <section className="history-panel report-panel report-limitations-panel">
          <p className="history-section-label">Technical notes</p>
          <h2>Analysis limitations</h2>
          {detail.limitations.length > 0 ? (
            <ul className="history-text-list">
              {detail.limitations.map((limitation, index) => (
                <li key={`limitation-${index}`}>{limitation}</li>
              ))}
            </ul>
          ) : (
            <p className="history-panel__note">
              No limitations were supplied.
            </p>
          )}
        </section>
      </div>
    </PageContainer>
  );
}

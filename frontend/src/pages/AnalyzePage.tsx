import { useState, type FormEvent } from "react";
import {
  AnalysisApiError,
  analyzeUrl,
  validateSubmittedUrl,
  type AnalysisSessionStatus,
  type AnalysisResponse,
  type RiskVerdict,
  type ScoredFinding,
} from "../api/analysis";
import { AppLink } from "../components/AppLink";
import { Button, PageContainer } from "../components/ui";

const verdictStyles: Record<RiskVerdict, string> = {
  "LOW RISK": "risk-verdict risk-verdict--low",
  "MEDIUM RISK": "risk-verdict risk-verdict--medium",
  "HIGH RISK": "risk-verdict risk-verdict--high",
  INCONCLUSIVE: "risk-verdict risk-verdict--inconclusive",
};

const severityStyles: Record<ScoredFinding["severity"], string> = {
  info: "border-subtle bg-graphite text-muted",
  low: "border-subtle bg-graphite text-muted",
  medium: "border-neutral/30 bg-neutral/10 text-neutral",
  high: "border-accent/35 bg-accent/10 text-accent-text",
};

const parserMessages: Record<string, string> = {
  empty_url: "The URL is empty.",
  invalid_hostname: "The hostname is invalid.",
  invalid_port: "The port is invalid.",
  malformed_url: "The URL is malformed.",
  missing_hostname: "The URL must include a hostname.",
  missing_scheme: "Include http:// or https:// in the URL.",
  unsupported_scheme: "Only HTTP and HTTPS URLs are supported.",
  url_too_long: "The URL exceeds the supported length.",
  whitespace_or_control_character:
    "The URL contains internal whitespace or control characters.",
  ambiguous_backslash: "The URL contains an unsupported backslash.",
};

function getApiErrorTitle(error: AnalysisApiError): string {
  if (error.code === "connection_error") return "API connection unavailable";
  if (error.status === 422) return "URL could not be analyzed";
  return "Analysis request failed";
}

function displayReportUrl(value: string | null): string {
  if (!value) return "Not available";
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

function EngineStatus({
  engine,
}: {
  engine: AnalysisResponse["engine_results"][number];
}) {
  const unavailable = engine.status === "unavailable";
  const statusText = unavailable
    ? "Unavailable"
    : engine.status === "completed_with_findings"
      ? `${engine.finding_count} finding${engine.finding_count === 1 ? "" : "s"}`
      : "Completed · no findings";

  return (
    <li className="flex flex-col gap-2 rounded-xl border border-white/[0.07] bg-black/20 p-4 sm:flex-row sm:items-center sm:justify-between">
      <div>
        <p className="text-sm font-medium text-zinc-200">
          {engine.engine === "domain_intelligence"
            ? "Domain intelligence"
            : "URL obfuscation"}
        </p>
        {unavailable && (
          <p className="mt-1 text-xs text-subtle">
            {engine.unavailable_reason === "engine_failure"
              ? `Engine failure${engine.error_type ? ` · ${engine.error_type}` : ""}`
              : engine.unavailable_reason === "invalid_input"
                ? "Input could not be analyzed"
                : engine.unavailable_reason === "input_too_long"
                  ? "Input exceeds the analysis limit"
                  : "This check is unavailable"}
          </p>
        )}
      </div>
      <span
        className={`w-fit rounded-full border px-2.5 py-1 text-xs font-medium ${
          unavailable
            ? "border-neutral/30 bg-neutral/10 text-neutral"
            : "border-subtle bg-graphite text-muted"
        }`}
      >
        {statusText}
      </span>
    </li>
  );
}

function FindingCard({ finding }: { finding: ScoredFinding }) {
  return (
    <article className={`public-finding public-finding--${finding.severity}`}>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h3 className="font-medium text-zinc-100">{finding.title}</h3>
          <p className="mt-1 break-all font-mono text-xs text-subtle">
            {finding.rule_id} · {finding.category}
          </p>
        </div>
        <span
          className={`rounded-full border px-2.5 py-1 text-xs font-semibold uppercase ${severityStyles[finding.severity]}`}
        >
          {finding.severity}
        </span>
      </div>
      <p className="mt-4 text-sm leading-6 text-muted">
        {finding.description}
      </p>
      <details className="report-evidence">
        <summary>Evidence details <span>{finding.evidence.length} item{finding.evidence.length === 1 ? "" : "s"}</span></summary>
        <ul className="mt-2 list-inside list-disc space-y-1 break-all font-mono text-xs leading-5 text-muted">
          {finding.evidence.map((item, index) => (
            <li key={`${finding.rule_id}-evidence-${index}`}>{item}</li>
          ))}
        </ul>
      </details>
      <div className="mt-4 flex flex-wrap gap-x-5 gap-y-2 border-t border-white/[0.06] pt-3 text-xs text-subtle">
        <span>Score contribution: {finding.score_contribution.toFixed(2)}</span>
        <span>Finding confidence: {(finding.confidence * 100).toFixed(0)}%</span>
        <span>
          Source:{" "}
          {finding.source_engines
            .map((source) =>
              source === "domain_intelligence"
                ? "Domain intelligence"
                : "URL obfuscation",
            )
            .join(", ")}
        </span>
      </div>
      {finding.duplicate_count > 0 && (
        <p className="mt-3 text-xs text-subtle">
          Duplicate rule findings were combined; this rule contributes once.
        </p>
      )}
      <p className="mt-3 text-sm text-primary">
        <span className="font-medium text-muted">Recommended action: </span>
        {finding.recommended_action}
      </p>
    </article>
  );
}

function AnalysisResults({ result }: { result: AnalysisResponse }) {
  const inconclusive = result.verdict === "INCONCLUSIVE";
  const riskIcon =
    result.verdict === "HIGH RISK" ? "⚠" : result.verdict === "LOW RISK" ? "🛡" : result.verdict === "INCONCLUSIVE" ? "?" : "!";

  return (
    <section aria-labelledby="results-title" aria-live="polite" className="public-report">
      <header className="report-header">
        <div className="report-header__meta">
          <span>Investigation report</span>
          <code>{result.analysis_id}</code>
          <time dateTime={result.analyzed_at}>{new Date(result.analyzed_at).toLocaleString()}</time>
        </div>
        <button className="ui-button ui-button--secondary report-print" onClick={() => window.print()} type="button">
          Print report
        </button>
      </header>
      <div>
        <p className="text-xs font-semibold uppercase tracking-[0.18em] text-accent-text">
          Investigation result
        </p>
        <h2
          id="results-title"
          className="mt-2 text-2xl font-semibold tracking-tight text-primary"
        >
          {inconclusive ? "Analysis is inconclusive" : "Analysis completed"}
        </h2>
      </div>

      <div
        className={`rounded-2xl border p-5 sm:p-6 ${verdictStyles[result.verdict]}`}
      >
        <div className="flex flex-col justify-between gap-5 sm:flex-row sm:items-center">
          <div className={`risk-symbol risk-symbol--${result.verdict.toLowerCase().replaceAll(" ", "-")}`} aria-hidden="true">{riskIcon}</div>
          <div>
            <p className="text-xs font-semibold uppercase tracking-[0.16em] opacity-75">
              {inconclusive ? "Provisional risk classification" : "Risk classification"}
            </p>
            <p className="mt-2 text-2xl font-bold tracking-tight sm:text-3xl">
              {result.risk_classification}
            </p>
            <p className="mt-2 text-sm opacity-80">Final verdict: {result.verdict}</p>
          </div>
          <div className="sm:text-right">
            <p className="text-4xl font-semibold tabular-nums">
              {result.risk_score.toFixed(2)}
              <span className="ml-1 text-base font-normal opacity-70">/ 100</span>
            </p>
            <p className="mt-1 text-xs uppercase tracking-wide opacity-70">
              Backend risk score
            </p>
          </div>
        </div>
        <div
          aria-label={`Risk score ${result.risk_score} out of 100`}
          className="mt-5 h-1.5 overflow-hidden rounded-full bg-black/30"
          role="img"
        >
          <div
            className="h-full rounded-full bg-current transition-[width]"
            style={{ width: `${result.risk_score}%` }}
          />
        </div>
        {inconclusive && (
          <p className="mt-4 text-sm leading-6 opacity-80">
            This score is provisional because the available checks or evidence
            do not support a conclusive verdict.
          </p>
        )}
      </div>

      <section className="report-metrics" aria-label="Investigation metrics">
        <div><span>Risk score</span><strong>{result.risk_score.toFixed(2)}<small> / 100</small></strong></div>
        <div><span>Analysis confidence</span><strong>{result.confidence.score.toFixed(1)}<small> / 100 · {result.confidence.level}</small></strong></div>
        <div><span>Findings</span><strong>{result.findings.length}</strong></div>
        <div><span>Completion</span><strong className="report-metrics__status">{result.analysis_status === "completed" ? "Completed" : "Inconclusive"}</strong></div>
      </section>

      <section className="report-url-structure report-panel">
        <div><span>Submitted URL</span><code>{displayReportUrl(result.submitted_url)}</code></div>
        <div><span>Normalized URL</span><code>{displayReportUrl(result.normalized_url)}</code></div>
      </section>

      <div className="grid gap-4 sm:grid-cols-2">
        <section className="rounded-xl border border-subtle bg-graphite/80 p-5 report-panel">
          <h3 className="text-sm font-semibold text-zinc-100">
            Analysis confidence
          </h3>
          <p className="mt-3 text-xl font-semibold text-zinc-200">
            {result.confidence.level}
            <span className="ml-2 text-sm font-normal text-subtle">
              {result.confidence.score.toFixed(1)} / 100
            </span>
          </p>
          <p className="mt-2 text-xs leading-5 text-subtle">
            Confidence describes analysis coverage and evidence reliability; it
            is not a probability of maliciousness.
          </p>
        </section>
        <section className="rounded-xl border border-subtle bg-graphite/80 p-5 report-panel report-engine-panel">
          <h3 className="text-sm font-semibold text-zinc-100">
            Analysis checks
          </h3>
          <ul className="mt-3 space-y-2">
            {result.engine_results.map((engine) => (
              <EngineStatus key={engine.engine} engine={engine} />
            ))}
          </ul>
        </section>
      </div>

      <section className="rounded-xl border border-subtle bg-graphite/80 p-5 sm:p-6 report-panel">
        <div className="flex items-center justify-between gap-3">
          <h3 className="text-lg font-semibold text-zinc-100">
            Findings and evidence
          </h3>
          <span className="text-xs text-subtle">
            {result.findings.length} reported
          </span>
        </div>
        {result.findings.length > 0 ? (
          <div className="mt-4 space-y-3">
            {result.findings.map((finding) => (
              <FindingCard
                key={`${finding.rule_id}-${finding.source_engines.join("-")}`}
                finding={finding}
              />
            ))}
          </div>
        ) : (
          <p className="mt-4 rounded-lg border border-white/[0.06] bg-black/20 p-4 text-sm leading-6 text-muted">
            No configured indicators were reported. This is not proof that the
            URL or website is legitimate or safe.
          </p>
        )}
      </section>

      <div className="grid gap-4 sm:grid-cols-2">
        <section className="rounded-xl border border-subtle bg-graphite/80 p-5 report-panel">
          <h3 className="text-sm font-semibold text-zinc-100">
            Assessment reasoning
          </h3>
          <ul className="mt-3 space-y-2 text-sm leading-6 text-muted">
            {result.reasons.map((reason, index) => (
              <li key={`reason-${index}`}>{reason}</li>
            ))}
          </ul>
        </section>
        <section className="rounded-xl border border-subtle bg-graphite/80 p-5 report-panel report-actions-panel">
          <h3 className="text-sm font-semibold text-zinc-100">
            Recommended actions
          </h3>
          <ul className="mt-3 space-y-2 text-sm leading-6 text-muted">
            {result.recommended_actions.map((action, index) => (
              <li key={`action-${index}`}>{action}</li>
            ))}
          </ul>
        </section>
      </div>

      <section className="report-panel report-limitations-panel public-limitations">
        <h3>Analysis limitations</h3>
        <ul className="mt-3 list-inside list-disc space-y-2 text-xs leading-5 text-subtle">
          {result.limitations.map((limitation, index) => (
            <li key={`limitation-${index}`}>{limitation}</li>
          ))}
        </ul>
        <p className="report-confidence-note">A low detected risk is not a guarantee of safety. Confidence reflects analysis coverage and evidence reliability, not a probability of maliciousness.</p>
      </section>
    </section>
  );
}

export default function AnalyzePage({
  sessionStatus,
  navigate,
}: {
  sessionStatus: AnalysisSessionStatus;
  navigate: (to: string) => void;
}) {
  const [url, setUrl] = useState("");
  const [isLoading, setIsLoading] = useState(false);
  const [inputError, setInputError] = useState<string | null>(null);
  const [apiError, setApiError] = useState<AnalysisApiError | null>(null);
  const [result, setResult] = useState<AnalysisResponse | null>(null);

  async function runAnalysis() {
    const validationError = validateSubmittedUrl(url);
    if (validationError) {
      setInputError(validationError);
      setApiError(null);
      setResult(null);
      return;
    }

    setInputError(null);
    setApiError(null);
    setResult(null);
    setIsLoading(true);
    try {
      setResult(await analyzeUrl(url, sessionStatus));
    } catch (error) {
      setApiError(
        error instanceof AnalysisApiError
          ? error
          : new AnalysisApiError(
              "The analysis request could not be completed.",
              "unexpected_error",
            ),
      );
    } finally {
      setIsLoading(false);
    }
  }

  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    void runAnalysis();
  }

  function handleUrlChange(value: string) {
    setUrl(value);
    setInputError(null);
    setApiError(null);
    setResult(null);
  }

  return (
    <PageContainer className="scanner-page" id="main-content">
      <div className="scanner-workspace">
        <section aria-labelledby="workspace-title" className="scanner-hero">
          <div className="scanner-hero__copy">
            <p className="scanner-eyebrow">
              <span aria-hidden="true" className="scanner-eyebrow__dot" />
              Public URL scanner
            </p>
            <h1 className="scanner-hero__title" id="workspace-title">
              Trust the signal.
              <span>Expose the threat.</span>
            </h1>
            <p className="scanner-hero__lead">
              Investigate suspicious URLs through structural intelligence,
              security signals, and explainable evidence — without opening the destination.
            </p>
            <div className="scanner-hero__actions">
              <a className="ui-button ui-button--primary" href="#scanner-title">
                Start Investigation
              </a>
              <a className="ui-button ui-button--secondary" href="#how-it-works">
                Explore How It Works
              </a>
            </div>
            <div className="scanner-hero__assurances">
              <span>
                <svg aria-hidden="true" viewBox="0 0 20 20" fill="none">
                  <path
                    d="m5 10 3.2 3.2L15.5 6"
                    stroke="currentColor"
                    strokeWidth="1.7"
                    strokeLinecap="round"
                    strokeLinejoin="round"
                  />
                </svg>
                No site visit
              </span>
              <span>
                <svg aria-hidden="true" viewBox="0 0 20 20" fill="none">
                  <path
                    d="M10 2.8 16 5v4.8c0 3.5-2.4 6.2-6 7.5-3.6-1.3-6-4-6-7.5V5l6-2.2Z"
                    stroke="currentColor"
                    strokeWidth="1.4"
                    strokeLinejoin="round"
                  />
                </svg>
                Explainable findings
              </span>
            </div>
          </div>

          <aside className="scanner-visual" aria-label="How URL analysis works">
            <div className="scanner-visual__head">
              <span>Investigation flow</span>
              <span className="scanner-visual__status">
                <span aria-hidden="true" />
                URL only
              </span>
            </div>
            <ol className="scanner-visual__steps">
              <li>
                <span>01</span>
                <div>
                  <strong>Parse the URL</strong>
                  <small>Structure and host details</small>
                </div>
              </li>
              <li>
                <span>02</span>
                <div>
                  <strong>Run configured checks</strong>
                  <small>Domain and obfuscation signals</small>
                </div>
              </li>
              <li>
                <span>03</span>
                <div>
                  <strong>Explain the result</strong>
                  <small>Evidence, confidence, and limits</small>
                </div>
              </li>
            </ol>
            <p className="scanner-visual__foot">
              <svg aria-hidden="true" viewBox="0 0 20 20" fill="none">
                <path
                  d="M10 2.8 16 5v4.8c0 3.5-2.4 6.2-6 7.5-3.6-1.3-6-4-6-7.5V5l6-2.2Z"
                  stroke="currentColor"
                  strokeWidth="1.4"
                  strokeLinejoin="round"
                />
              </svg>
              The destination is never loaded
            </p>
          </aside>
        </section>

        <section aria-labelledby="scanner-title" className="scanner-card">
          <div className="scanner-card__header">
            <div>
              <p className="scanner-card__eyebrow">Start an investigation</p>
              <h2 id="scanner-title">Enter a suspicious URL</h2>
            </div>
            <span className="scanner-card__public-label">
              <span aria-hidden="true" />
              Account not required
            </span>
          </div>

          <form aria-label="URL analysis" noValidate onSubmit={handleSubmit}>
            <label className="scanner-field-label" htmlFor="url-input">
              URL to investigate
            </label>
            <div className="scanner-input-row">
              <input
                id="url-input"
                type="text"
                inputMode="url"
                autoCapitalize="none"
                autoCorrect="off"
                spellCheck={false}
                placeholder="https://example.com/account/sign-in"
                value={url}
                disabled={isLoading}
                aria-invalid={Boolean(inputError)}
                aria-describedby={inputError ? "url-error" : "url-help"}
                onChange={(event) => handleUrlChange(event.target.value)}
                className="scanner-input"
              />
              <Button
                type="submit"
                disabled={isLoading}
                className="analysis-submit"
              >
                {isLoading ? "Analyzing…" : "Analyze URL"}
                {isLoading ? (
                  <span
                    aria-hidden="true"
                    className="size-4 animate-spin rounded-full border-2 border-obsidian/30 border-t-obsidian"
                  />
                ) : (
                  <svg
                    aria-hidden="true"
                    viewBox="0 0 20 20"
                    fill="none"
                    className="size-4"
                  >
                    <path
                      d="M4.2 10h11.6m-4.7-4.7 4.7 4.7-4.7 4.7"
                      stroke="currentColor"
                      strokeWidth="1.5"
                      strokeLinecap="round"
                      strokeLinejoin="round"
                    />
                  </svg>
                )}
              </Button>
            </div>
            {inputError ? (
              <p className="scanner-input-error" id="url-error" role="alert">
                {inputError}
              </p>
            ) : (
              <div className="scanner-input-help" id="url-help">
                <span>HTTP and HTTPS only · maximum 8,192 characters</span>
                <span>{Array.from(url).length.toLocaleString()} / 8,192</span>
              </div>
            )}
          </form>

          <p className="scanner-privacy-note">
            <svg aria-hidden="true" viewBox="0 0 20 20" fill="none">
              <path
                d="M10 2.8 16 5v4.8c0 3.5-2.4 6.2-6 7.5-3.6-1.3-6-4-6-7.5V5l6-2.2Z"
                stroke="currentColor"
                strokeWidth="1.4"
                strokeLinejoin="round"
              />
              <path
                d="m7.5 10 1.7 1.7 3.4-3.6"
                stroke="currentColor"
                strokeWidth="1.4"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            </svg>
            PHISHPRINT analyzes the URL text. The target website is not opened
            or executed.
          </p>

          {isLoading && (
            <p className="scanner-loading" role="status">
              <span aria-hidden="true" className="scanner-loading__indicator" />
              Checking URL structure and configured signals…
            </p>
          )}

          {apiError && (
            <div className="scanner-error" role="alert">
              <div>
                <h2>{getApiErrorTitle(apiError)}</h2>
                <p>{apiError.message}</p>
                {apiError.errors.length > 0 && (
                  <ul>
                    {apiError.errors.map((code) => (
                      <li key={code}>
                        {parserMessages[code] ??
                          "The URL was rejected by the parser."}
                      </li>
                    ))}
                  </ul>
                )}
              </div>
              {apiError.status !== 422 && (
                <button
                  type="button"
                  onClick={() => void runAnalysis()}
                  className="scanner-error__retry"
                >
                  Retry analysis
                </button>
              )}
            </div>
          )}
        </section>

        {result && <AnalysisResults result={result} />}

        {sessionStatus !== "authenticated" && (
          <aside
            className="scanner-account"
            id="security"
            aria-labelledby="account-entry-title"
          >
            <div>
              <p className="scanner-account__eyebrow">Optional account</p>
              <h2 id="account-entry-title">Keep investigations connected.</h2>
              <p>
                Sign in before scanning to save new investigations to your
                account. Browse and reopen saved investigations from History.
              </p>
            </div>
            <div className="scanner-account__actions">
              <AppLink
                to="/login"
                navigate={navigate}
                className="ui-button ui-button--secondary"
              >
                Sign in
              </AppLink>
              <AppLink
                to="/register"
                navigate={navigate}
                className="ui-button ui-button--quiet"
              >
                Create account
              </AppLink>
            </div>
          </aside>
        )}

        <section
          aria-labelledby="how-it-works-title"
          className="scanner-method"
          id="how-it-works"
        >
          <div className="scanner-method__heading">
            <p>How it works</p>
            <h2 id="how-it-works-title">A clear view of the signals.</h2>
          </div>
          <div className="scanner-method__grid">
            <article>
              <span>01</span>
              <h3>Inspect the URL itself</h3>
              <p>
                PHISHPRINT evaluates the submitted address and its structure,
                not the page behind it.
              </p>
            </article>
            <article>
              <span>02</span>
              <h3>See checks and findings</h3>
              <p>
                Review the available engine checks, their findings, and
                supporting evidence.
              </p>
            </article>
            <article>
              <span>03</span>
              <h3>Understand limitations</h3>
              <p>
                Risk and confidence describe the returned analysis—not a
                guarantee about what a site will do.
              </p>
            </article>
          </div>
        </section>
      </div>
    </PageContainer>
  );
}

import { readCsrfCookie } from "./auth";

export type FindingSeverity = "info" | "low" | "medium" | "high";
export type RiskClassification = "LOW RISK" | "MEDIUM RISK" | "HIGH RISK";
export type RiskVerdict = RiskClassification | "INCONCLUSIVE";

export interface EngineResult {
  engine: "domain_intelligence" | "url_obfuscation";
  status:
    | "completed_with_findings"
    | "completed_no_findings"
    | "unavailable";
  finding_count: number;
  unavailable_reason:
    | "invalid_input"
    | "input_too_long"
    | "engine_failure"
    | null;
  error_type: string | null;
}

export interface ScoredFinding {
  rule_id: string;
  category: string;
  severity: FindingSeverity;
  confidence: number;
  title: string;
  description: string;
  evidence: string[];
  recommended_action: string;
  source_engines: Array<"domain_intelligence" | "url_obfuscation">;
  severity_weight: number;
  evidence_quality: number;
  score_contribution: number;
  duplicate_count: number;
  aggregation_notes: string[];
}

export interface ConfidenceAssessment {
  score: number;
  level: "LOW" | "MEDIUM" | "HIGH";
  components: {
    check_record_coverage: number;
    analysis_coverage: number;
    engine_availability: number;
    evidence_quality: number;
    finding_reliability: number;
  };
}

export interface AnalysisResponse {
  analysis_id: string;
  submitted_url: string;
  normalized_url: string | null;
  input_status: "valid";
  analysis_status: "completed" | "inconclusive";
  engine_results: EngineResult[];
  findings: ScoredFinding[];
  risk_score: number;
  risk_classification: RiskClassification;
  verdict: RiskVerdict;
  confidence: ConfidenceAssessment;
  analyzed_at: string;
  reasons: string[];
  recommended_actions: string[];
  limitations: string[];
}

export type AnalysisSessionStatus =
  | "authenticated"
  | "anonymous"
  | "unknown";

export interface AnalysisApiErrorPayload {
  detail?: {
    code?: string;
    message?: string;
    errors?: string[];
  };
}

const API_PATH = "/api/v1/analyze";
const MAX_URL_LENGTH = 8192;
const severities = new Set<FindingSeverity>(["info", "low", "medium", "high"]);
const riskClassifications = new Set<RiskClassification>([
  "LOW RISK",
  "MEDIUM RISK",
  "HIGH RISK",
]);
const engines = new Set(["domain_intelligence", "url_obfuscation"]);
const engineStatuses = new Set([
  "completed_with_findings",
  "completed_no_findings",
  "unavailable",
]);
const unavailableReasons = new Set([
  "invalid_input",
  "input_too_long",
  "engine_failure",
]);

export class AnalysisApiError extends Error {
  constructor(
    message: string,
    readonly code: string,
    readonly status?: number,
    readonly errors: string[] = [],
  ) {
    super(message);
    this.name = "AnalysisApiError";
  }
}

export function validateSubmittedUrl(value: string): string | null {
  const candidate = value.trim();
  if (!candidate) return "Enter a URL to investigate.";
  if (Array.from(value).length > MAX_URL_LENGTH) {
    return `URLs must be ${MAX_URL_LENGTH.toLocaleString()} characters or fewer.`;
  }
  if (/[\s\u0000-\u001f\u007f]/u.test(candidate)) {
    return "The URL cannot contain internal whitespace or control characters.";
  }
  if (candidate.includes("\\")) {
    return "The URL cannot contain backslashes.";
  }

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return "Enter a valid URL beginning with http:// or https://.";
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return "Only HTTP and HTTPS URLs are supported.";
  }
  if (!parsed.hostname) return "The URL must include a hostname.";
  return null;
}

export async function analyzeUrl(
  url: string,
  sessionStatus: AnalysisSessionStatus = "unknown",
): Promise<AnalysisResponse> {
  const configuredBase =
    import.meta.env.VITE_PHISHPRINT_API_BASE_URL?.replace(/\/+$/u, "") ?? "";
  const csrfToken = readCsrfCookie();
  if (sessionStatus === "authenticated" && !csrfToken) {
    throw new AnalysisApiError(
      "The required security token is unavailable. Refresh the page and try again.",
      "csrf_unavailable",
    );
  }

  let response: Response;
  try {
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
    };
    // The session cookie is HttpOnly; the backend may require this pair even
    // after /me reports anonymous because a stale session cookie can remain.
    if (csrfToken) headers["X-CSRFToken"] = csrfToken;

    response = await fetch(`${configuredBase}${API_PATH}`, {
      method: "POST",
      headers,
      body: JSON.stringify({ url }),
      credentials: "include",
      redirect: "error",
      referrerPolicy: "no-referrer",
    });
  } catch {
    throw new AnalysisApiError(
      "Could not connect to the PHISHPRINT API. Check the backend and try again.",
      "connection_error",
    );
  }

  let payload: unknown;
  try {
    payload = await response.json();
  } catch {
    throw new AnalysisApiError(
      "The PHISHPRINT API returned an unreadable response.",
      "invalid_response",
      response.status,
    );
  }

  if (!response.ok) {
    throw toApiError(payload, response.status);
  }
  if (!isAnalysisResponse(payload)) {
    throw new AnalysisApiError(
      "The PHISHPRINT API returned data in an unexpected format.",
      "invalid_response",
      response.status,
    );
  }

  return payload;
}

function toApiError(payload: unknown, status: number): AnalysisApiError {
  const detail = isRecord(payload) && isRecord(payload.detail)
    ? payload.detail
    : {};
  const code = typeof detail.code === "string" ? detail.code : "api_error";
  const message =
    typeof detail.message === "string"
      ? detail.message
      : "The PHISHPRINT API could not complete the request.";
  const errors = Array.isArray(detail.errors)
    ? detail.errors.filter((error): error is string => typeof error === "string")
    : [];
  return new AnalysisApiError(message, code, status, errors);
}

function isAnalysisResponse(value: unknown): value is AnalysisResponse {
  if (!isRecord(value)) return false;
  const isInconclusive = value.verdict === "INCONCLUSIVE";
  return (
    typeof value.analysis_id === "string" &&
    typeof value.submitted_url === "string" &&
    (typeof value.normalized_url === "string" || value.normalized_url === null) &&
    value.input_status === "valid" &&
    (value.analysis_status === "completed" ||
      value.analysis_status === "inconclusive") &&
    Array.isArray(value.engine_results) &&
    value.engine_results.every(isEngineResult) &&
    Array.isArray(value.findings) &&
    value.findings.every(isScoredFinding) &&
    isFiniteInRange(value.risk_score, 0, 100) &&
    typeof value.risk_classification === "string" &&
    riskClassifications.has(value.risk_classification as RiskClassification) &&
    typeof value.verdict === "string" &&
    (riskClassifications.has(value.verdict as RiskClassification) ||
      value.verdict === "INCONCLUSIVE") &&
    value.analysis_status ===
      (isInconclusive ? "inconclusive" : "completed") &&
    (isInconclusive || value.risk_classification === value.verdict) &&
    isConfidenceAssessment(value.confidence) &&
    typeof value.analyzed_at === "string" &&
    Number.isFinite(Date.parse(value.analyzed_at)) &&
    isStringArray(value.reasons) &&
    isStringArray(value.recommended_actions) &&
    isStringArray(value.limitations)
  );
}

function isEngineResult(value: unknown): value is EngineResult {
  if (!isRecord(value)) return false;
  const findingCountIsValid =
    Number.isInteger(value.finding_count) &&
    (value.finding_count as number) >= 0;
  const stateIsConsistent =
    value.status === "unavailable"
      ? findingCountIsValid &&
        value.finding_count === 0 &&
        value.unavailable_reason !== null
      : value.status === "completed_with_findings"
        ? findingCountIsValid &&
          (value.finding_count as number) > 0 &&
          value.unavailable_reason === null &&
          value.error_type === null
        : findingCountIsValid &&
          value.finding_count === 0 &&
          value.unavailable_reason === null &&
          value.error_type === null;
  return (
    typeof value.engine === "string" &&
    engines.has(value.engine) &&
    typeof value.status === "string" &&
    engineStatuses.has(value.status) &&
    findingCountIsValid &&
    (value.unavailable_reason === null ||
      (typeof value.unavailable_reason === "string" &&
        unavailableReasons.has(value.unavailable_reason))) &&
    (value.error_type === null || typeof value.error_type === "string") &&
    stateIsConsistent
  );
}

function isScoredFinding(value: unknown): value is ScoredFinding {
  if (!isRecord(value)) return false;
  return (
    isNonEmptyString(value.rule_id) &&
    isNonEmptyString(value.category) &&
    typeof value.severity === "string" &&
    severities.has(value.severity as FindingSeverity) &&
    isFiniteInRange(value.confidence, 0, 1) &&
    isNonEmptyString(value.title) &&
    isNonEmptyString(value.description) &&
    isStringArray(value.evidence) &&
    value.evidence.length > 0 &&
    isNonEmptyString(value.recommended_action) &&
    Array.isArray(value.source_engines) &&
    value.source_engines.length > 0 &&
    value.source_engines.every(
      (engine) => typeof engine === "string" && engines.has(engine),
    ) &&
    isFiniteInRange(value.severity_weight, 0, 100) &&
    isFiniteInRange(value.evidence_quality, 0, 1) &&
    isFiniteInRange(value.score_contribution, 0, 100) &&
    Number.isInteger(value.duplicate_count) &&
    (value.duplicate_count as number) >= 0 &&
    isStringArray(value.aggregation_notes)
  );
}

function isConfidenceAssessment(value: unknown): value is ConfidenceAssessment {
  if (!isRecord(value) || !isRecord(value.components)) return false;
  return (
    isFiniteInRange(value.score, 0, 100) &&
    (value.level === "LOW" || value.level === "MEDIUM" || value.level === "HIGH") &&
    isFiniteInRange(value.components.check_record_coverage, 0, 1) &&
    isFiniteInRange(value.components.analysis_coverage, 0, 1) &&
    isFiniteInRange(value.components.engine_availability, 0, 1) &&
    isFiniteInRange(value.components.evidence_quality, 0, 1) &&
    isFiniteInRange(value.components.finding_reliability, 0, 1)
  );
}

function isFiniteInRange(
  value: unknown,
  minimum: number,
  maximum: number,
): value is number {
  return (
    typeof value === "number" &&
    Number.isFinite(value) &&
    value >= minimum &&
    value <= maximum
  );
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === "string");
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.length > 0;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

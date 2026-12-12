import type {
  ConfidenceAssessment,
  EngineResult,
  RiskClassification,
  RiskVerdict,
  ScoredFinding,
} from "./analysis";
import { readCsrfCookie } from "./auth";

export type HistoryAnalysisStatus = "completed" | "inconclusive";

export interface AnalysisHistorySummary {
  analysis_id: string;
  submitted_url: string;
  normalized_url: string | null;
  risk_score: number;
  risk_classification: RiskClassification;
  verdict: RiskVerdict;
  confidence_score: number;
  confidence_level: "LOW" | "MEDIUM" | "HIGH";
  analysis_status: HistoryAnalysisStatus;
  analyzed_at: string;
  created_at: string;
}

export interface AnalysisHistoryFinding extends ScoredFinding {
  position: number;
}

export interface AnalysisHistoryDetail extends AnalysisHistorySummary {
  confidence_components: ConfidenceAssessment["components"];
  reasons: string[];
  recommended_actions: string[];
  limitations: string[];
  engine_checks: EngineResult[];
  findings: AnalysisHistoryFinding[];
}

export interface AnalysisHistoryPage {
  items: AnalysisHistorySummary[];
  total: number;
  limit: number;
  offset: number;
}

export interface AnalysisHistoryFilters {
  risk_classification?: RiskClassification;
  analysis_status?: HistoryAnalysisStatus;
}

export class HistoryApiError extends Error {
  constructor(
    message: string,
    readonly code: string,
    readonly status?: number,
  ) {
    super(message);
    this.name = "HistoryApiError";
  }
}

export const HISTORY_PAGE_SIZE = 10;

const API_PREFIX = "/api/v1";
const API_PATH = `${API_PREFIX}/analyses`;
const riskClassifications = new Set<RiskClassification>([
  "LOW RISK",
  "MEDIUM RISK",
  "HIGH RISK",
]);
const verdicts = new Set<RiskVerdict>([
  ...riskClassifications,
  "INCONCLUSIVE",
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
const severities = new Set(["info", "low", "medium", "high"]);

function apiUrl(path: string): string {
  const configuredBase =
    import.meta.env.VITE_PHISHPRINT_API_BASE_URL?.replace(/\/+$/u, "") ?? "";
  return `${configuredBase}${API_PATH}${path}`;
}

function apiBaseUrl(): string {
  return (
    import.meta.env.VITE_PHISHPRINT_API_BASE_URL?.replace(/\/+$/u, "") ?? ""
  );
}

async function requestJson(path: string): Promise<unknown> {
  let response: Response;
  try {
    response = await fetch(apiUrl(path), {
      method: "GET",
      credentials: "include",
      cache: "no-store",
      redirect: "error",
      referrerPolicy: "no-referrer",
    });
  } catch {
    throw new HistoryApiError(
      "Could not connect to the PHISHPRINT API. Check the backend and try again.",
      "connection_error",
    );
  }

  let payload: unknown;
  try {
    payload = await response.json();
  } catch {
    throw new HistoryApiError(
      "The PHISHPRINT API returned an unreadable response.",
      "invalid_response",
      response.status,
    );
  }

  if (!response.ok) {
    const detail =
      isRecord(payload) && isRecord(payload.detail) ? payload.detail : null;
    const code =
      detail && typeof detail.code === "string"
        ? detail.code
        : "history_request_failed";
    const message =
      detail && typeof detail.message === "string"
        ? detail.message
        : response.status === 401
          ? "Sign in again to view saved investigations."
          : "The PHISHPRINT API could not load this investigation.";
    throw new HistoryApiError(message, code, response.status);
  }

  return payload;
}

async function getCsrfToken(): Promise<string> {
  let response: Response;
  try {
    response = await fetch(`${apiBaseUrl()}${API_PREFIX}/auth/csrf`, {
      method: "GET",
      credentials: "include",
      cache: "no-store",
      redirect: "error",
      referrerPolicy: "no-referrer",
    });
  } catch {
    throw new HistoryApiError(
      "Could not connect to the PHISHPRINT API. Check the backend and try again.",
      "connection_error",
    );
  }

  if (!response.ok) {
    throw await responseError(response);
  }

  const token = readCsrfCookie();
  if (!token) {
    throw new HistoryApiError(
      "The security token could not be initialized. Check the browser and API origin configuration.",
      "csrf_unavailable",
      response.status,
    );
  }
  return token;
}

async function responseError(response: Response): Promise<HistoryApiError> {
  let payload: unknown;
  try {
    payload = await response.json();
  } catch {
    payload = null;
  }

  const detail =
    isRecord(payload) && isRecord(payload.detail) ? payload.detail : null;
  const code =
    detail && typeof detail.code === "string"
      ? detail.code
      : "history_request_failed";
  const message =
    detail && typeof detail.message === "string"
      ? detail.message
      : response.status === 401
        ? "Sign in again to manage saved investigations."
        : "The PHISHPRINT API could not complete this history request.";
  return new HistoryApiError(message, code, response.status);
}

export async function getAnalysisHistory(
  limit = HISTORY_PAGE_SIZE,
  offset = 0,
  filters: AnalysisHistoryFilters = {},
): Promise<AnalysisHistoryPage> {
  const query = new URLSearchParams({
    limit: String(limit),
    offset: String(offset),
  });
  if (filters.risk_classification) {
    query.set("risk_classification", filters.risk_classification);
  }
  if (filters.analysis_status) {
    query.set("analysis_status", filters.analysis_status);
  }
  const payload = await requestJson(`?${query.toString()}`);
  if (!isAnalysisHistoryPage(payload)) {
    throw new HistoryApiError(
      "The PHISHPRINT API returned history in an unexpected format.",
      "invalid_response",
    );
  }
  return payload;
}

export async function deleteAnalysisHistory(
  analysisId: string,
): Promise<void> {
  const csrfToken = await getCsrfToken();
  let response: Response;
  try {
    response = await fetch(
      apiUrl(`/${encodeURIComponent(analysisId)}`),
      {
        method: "DELETE",
        headers: { "X-CSRFToken": csrfToken },
        credentials: "include",
        cache: "no-store",
        redirect: "error",
        referrerPolicy: "no-referrer",
      },
    );
  } catch {
    throw new HistoryApiError(
      "Could not connect to the PHISHPRINT API. Check the backend and try again.",
      "connection_error",
    );
  }

  if (!response.ok) throw await responseError(response);
  if (response.status !== 204) {
    throw new HistoryApiError(
      "The PHISHPRINT API returned an unexpected deletion response.",
      "invalid_response",
      response.status,
    );
  }
}

export async function getAnalysisHistoryDetail(
  analysisId: string,
): Promise<AnalysisHistoryDetail> {
  const payload = await requestJson(`/${encodeURIComponent(analysisId)}`);
  if (!isAnalysisHistoryDetail(payload)) {
    throw new HistoryApiError(
      "The PHISHPRINT API returned investigation details in an unexpected format.",
      "invalid_response",
    );
  }
  return payload;
}

function isAnalysisHistoryPage(value: unknown): value is AnalysisHistoryPage {
  return (
    isRecord(value) &&
    Array.isArray(value.items) &&
    value.items.every(isAnalysisHistorySummary) &&
    isIntegerAtLeast(value.total, 0) &&
    isIntegerAtLeast(value.limit, 1) &&
    isIntegerAtLeast(value.offset, 0)
  );
}

function isAnalysisHistorySummary(
  value: unknown,
): value is AnalysisHistorySummary {
  return (
    isRecord(value) &&
    typeof value.analysis_id === "string" &&
    typeof value.submitted_url === "string" &&
    (typeof value.normalized_url === "string" ||
      value.normalized_url === null) &&
    isFiniteInRange(value.risk_score, 0, 100) &&
    typeof value.risk_classification === "string" &&
    riskClassifications.has(value.risk_classification as RiskClassification) &&
    typeof value.verdict === "string" &&
    verdicts.has(value.verdict as RiskVerdict) &&
    isFiniteInRange(value.confidence_score, 0, 100) &&
    (value.confidence_level === "LOW" ||
      value.confidence_level === "MEDIUM" ||
      value.confidence_level === "HIGH") &&
    (value.analysis_status === "completed" ||
      value.analysis_status === "inconclusive") &&
    value.analysis_status ===
      (value.verdict === "INCONCLUSIVE" ? "inconclusive" : "completed") &&
    isDateString(value.analyzed_at) &&
    isDateString(value.created_at)
  );
}

function isAnalysisHistoryDetail(
  value: unknown,
): value is AnalysisHistoryDetail {
  if (!isRecord(value)) return false;
  const detail = value;
  if (!isAnalysisHistorySummary(value)) return false;
  return (
    isConfidenceComponents(detail.confidence_components) &&
    isStringArray(detail.reasons) &&
    isStringArray(detail.recommended_actions) &&
    isStringArray(detail.limitations) &&
    Array.isArray(detail.engine_checks) &&
    detail.engine_checks.every(isEngineResult) &&
    Array.isArray(detail.findings) &&
    detail.findings.every(isFinding)
  );
}

function isEngineResult(value: unknown): value is EngineResult {
  if (!isRecord(value)) return false;
  const findingCount = value.finding_count;
  const countIsValid = isIntegerAtLeast(findingCount, 0);
  const statusIsConsistent =
    value.status === "unavailable"
      ? countIsValid &&
          findingCount === 0 &&
        value.unavailable_reason !== null
      : value.status === "completed_with_findings"
        ? countIsValid &&
            findingCount > 0 &&
          value.unavailable_reason === null &&
          value.error_type === null
        : countIsValid &&
          findingCount === 0 &&
          value.unavailable_reason === null &&
          value.error_type === null;

  return (
    typeof value.engine === "string" &&
    engines.has(value.engine) &&
    typeof value.status === "string" &&
    engineStatuses.has(value.status) &&
    (value.unavailable_reason === null ||
      (typeof value.unavailable_reason === "string" &&
        unavailableReasons.has(value.unavailable_reason))) &&
    (value.error_type === null || typeof value.error_type === "string") &&
    statusIsConsistent
  );
}

function isFinding(value: unknown): value is AnalysisHistoryFinding {
  return (
    isRecord(value) &&
    isIntegerAtLeast(value.position, 0) &&
    typeof value.rule_id === "string" &&
    value.rule_id.length > 0 &&
    typeof value.category === "string" &&
    value.category.length > 0 &&
    typeof value.severity === "string" &&
    severities.has(value.severity) &&
    isFiniteInRange(value.confidence, 0, 1) &&
    typeof value.title === "string" &&
    value.title.length > 0 &&
    typeof value.description === "string" &&
    Array.isArray(value.evidence) &&
    value.evidence.every((item) => typeof item === "string") &&
    typeof value.recommended_action === "string" &&
    Array.isArray(value.source_engines) &&
    value.source_engines.length > 0 &&
    value.source_engines.every(
      (engine) => typeof engine === "string" && engines.has(engine),
    ) &&
    isFiniteInRange(value.severity_weight, 0, 100) &&
    isFiniteInRange(value.evidence_quality, 0, 1) &&
    isFiniteInRange(value.score_contribution, 0, 100) &&
    isIntegerAtLeast(value.duplicate_count, 0) &&
    isStringArray(value.aggregation_notes)
  );
}

function isConfidenceComponents(
  value: unknown,
): value is ConfidenceAssessment["components"] {
  return (
    isRecord(value) &&
    isFiniteInRange(value.check_record_coverage, 0, 1) &&
    isFiniteInRange(value.analysis_coverage, 0, 1) &&
    isFiniteInRange(value.engine_availability, 0, 1) &&
    isFiniteInRange(value.evidence_quality, 0, 1) &&
    isFiniteInRange(value.finding_reliability, 0, 1)
  );
}

function isDateString(value: unknown): value is string {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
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

function isIntegerAtLeast(value: unknown, minimum: number): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= minimum;
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === "string");
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

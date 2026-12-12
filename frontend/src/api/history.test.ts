import { afterEach, describe, expect, it, vi } from "vitest";
import {
  deleteAnalysisHistory,
  getAnalysisHistory,
  getAnalysisHistoryDetail,
  HistoryApiError,
} from "./history";

const summary = {
  analysis_id: "12345678-1234-5678-1234-567812345678",
  submitted_url: "https://example.com/login",
  normalized_url: "https://example.com/login",
  risk_score: 35,
  risk_classification: "MEDIUM RISK",
  verdict: "MEDIUM RISK",
  confidence_score: 90,
  confidence_level: "HIGH",
  analysis_status: "completed",
  analyzed_at: "2026-01-01T00:00:00Z",
  created_at: "2026-01-01T00:00:00Z",
} as const;

const detail = {
  ...summary,
  confidence_components: {
    check_record_coverage: 1,
    analysis_coverage: 1,
    engine_availability: 0.5,
    evidence_quality: 0.7,
    finding_reliability: 0.9,
  },
  reasons: ["A configured rule contributed to the score."],
  recommended_actions: ["Review the destination before interacting."],
  limitations: ["Analysis uses offline heuristic indicators."],
  engine_checks: [
    {
      engine: "domain_intelligence",
      status: "completed_no_findings",
      finding_count: 0,
      unavailable_reason: null,
      error_type: null,
    },
    {
      engine: "url_obfuscation",
      status: "unavailable",
      finding_count: 0,
      unavailable_reason: "engine_failure",
      error_type: "RuntimeError",
    },
  ],
  findings: [
    {
      position: 0,
      rule_id: "domain.test_indicator",
      category: "domain_structure",
      severity: "high",
      confidence: 0.9,
      title: "Test indicator",
      description: "A test finding.",
      evidence: ["A supplied evidence item."],
      recommended_action: "Review the destination.",
      source_engines: ["domain_intelligence"],
      severity_weight: 50,
      evidence_quality: 0.7,
      score_contribution: 35,
      duplicate_count: 0,
      aggregation_notes: [],
    },
  ],
} as const;

function mockResponse(payload: unknown, status = 200) {
  return {
    ok: status >= 200 && status < 300,
    status,
    json: vi.fn().mockResolvedValue(payload),
  };
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("analysis history API", () => {
  it("requests the existing owner-scoped paginated endpoint with credentials", async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      mockResponse({ items: [summary], total: 21, limit: 10, offset: 10 }),
    );
    vi.stubGlobal("fetch", fetchMock);

    await expect(getAnalysisHistory(10, 10)).resolves.toMatchObject({
      items: [summary],
      total: 21,
      limit: 10,
      offset: 10,
    });

    expect(fetchMock).toHaveBeenCalledWith(
      "/api/v1/analyses?limit=10&offset=10",
      expect.objectContaining({
        method: "GET",
        credentials: "include",
        cache: "no-store",
      }),
    );
  });

  it("uses only the filters supported by the history endpoint", async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      mockResponse({ items: [summary], total: 1, limit: 10, offset: 0 }),
    );
    vi.stubGlobal("fetch", fetchMock);

    await getAnalysisHistory(10, 0, {
      risk_classification: "MEDIUM RISK",
      analysis_status: "completed",
    });

    expect(fetchMock).toHaveBeenCalledWith(
      "/api/v1/analyses?limit=10&offset=0&risk_classification=MEDIUM+RISK&analysis_status=completed",
      expect.objectContaining({ method: "GET", credentials: "include" }),
    );
  });

  it("requests and validates a detail response using the existing analysis ID route", async () => {
    const fetchMock = vi.fn().mockResolvedValue(mockResponse(detail));
    vi.stubGlobal("fetch", fetchMock);

    await expect(
      getAnalysisHistoryDetail(summary.analysis_id),
    ).resolves.toMatchObject({
      analysis_id: summary.analysis_id,
      findings: detail.findings,
      engine_checks: detail.engine_checks,
    });

    expect(fetchMock).toHaveBeenCalledWith(
      `/api/v1/analyses/${summary.analysis_id}`,
      expect.objectContaining({ method: "GET", credentials: "include" }),
    );
  });

  it("deletes an owned record with credentials and the CSRF cookie token", async () => {
    vi.spyOn(document, "cookie", "get").mockReturnValue(
      "__Host-phishprint_csrf=csrf-value",
    );
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce({ ok: true, status: 204 })
      .mockResolvedValueOnce({ ok: true, status: 204 });
    vi.stubGlobal("fetch", fetchMock);

    await expect(deleteAnalysisHistory(summary.analysis_id)).resolves.toBeUndefined();

    expect(fetchMock).toHaveBeenNthCalledWith(
      1,
      "/api/v1/auth/csrf",
      expect.objectContaining({ method: "GET", credentials: "include" }),
    );
    expect(fetchMock).toHaveBeenNthCalledWith(
      2,
      `/api/v1/analyses/${summary.analysis_id}`,
      expect.objectContaining({
        method: "DELETE",
        credentials: "include",
        cache: "no-store",
        headers: { "X-CSRFToken": "csrf-value" },
      }),
    );
  });

  it("rejects deletion responses that do not match the backend's 204 contract", async () => {
    vi.spyOn(document, "cookie", "get").mockReturnValue(
      "__Host-phishprint_csrf=csrf-value",
    );
    vi.stubGlobal(
      "fetch",
      vi
        .fn()
        .mockResolvedValueOnce({ ok: true, status: 204 })
        .mockResolvedValueOnce({ ok: true, status: 200 }),
    );

    await expect(deleteAnalysisHistory(summary.analysis_id)).rejects.toMatchObject({
      name: "HistoryApiError",
      code: "invalid_response",
    });
  });

  it("does not issue a deletion without the CSRF cookie token", async () => {
    vi.spyOn(document, "cookie", "get").mockReturnValue("");
    const fetchMock = vi.fn().mockResolvedValue({ ok: true, status: 204 });
    vi.stubGlobal("fetch", fetchMock);

    await expect(deleteAnalysisHistory(summary.analysis_id)).rejects.toMatchObject({
      name: "HistoryApiError",
      code: "csrf_unavailable",
    });
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("preserves backend deletion errors for the caller", async () => {
    vi.spyOn(document, "cookie", "get").mockReturnValue(
      "__Host-phishprint_csrf=csrf-value",
    );
    vi.stubGlobal(
      "fetch",
      vi
        .fn()
        .mockResolvedValueOnce({ ok: true, status: 204 })
        .mockResolvedValueOnce(
          mockResponse(
            {
              detail: {
                code: "analysis_not_found",
                message: "Analysis not found.",
                errors: [],
              },
            },
            404,
          ),
        ),
    );

    await expect(deleteAnalysisHistory(summary.analysis_id)).rejects.toMatchObject({
      code: "analysis_not_found",
      status: 404,
    });
  });

  it("rejects unexpected API response shapes", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(mockResponse({ items: [] })));

    await expect(getAnalysisHistory()).rejects.toMatchObject({
      name: "HistoryApiError",
      code: "invalid_response",
    });
  });

  it("surfaces API errors without inventing a history response", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        mockResponse(
          {
            detail: {
              code: "analysis_not_found",
              message: "Analysis not found.",
              errors: [],
            },
          },
          404,
        ),
      ),
    );

    await expect(
      getAnalysisHistoryDetail(summary.analysis_id),
    ).rejects.toBeInstanceOf(HistoryApiError);
  });
});

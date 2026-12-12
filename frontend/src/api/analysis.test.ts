import { afterEach, describe, expect, it, vi } from "vitest";
import {
  AnalysisApiError,
  analyzeUrl,
  validateSubmittedUrl,
  type AnalysisResponse,
} from "./analysis";

const responseFixture: AnalysisResponse = {
  analysis_id: "12345678-1234-5678-1234-567812345678",
  submitted_url: "https://user:secret@example.com/login",
  normalized_url: "https://example.com/login",
  input_status: "valid",
  analysis_status: "completed",
  engine_results: [
    {
      engine: "domain_intelligence",
      status: "completed_no_findings",
      finding_count: 0,
      unavailable_reason: null,
      error_type: null,
    },
    {
      engine: "url_obfuscation",
      status: "completed_no_findings",
      finding_count: 0,
      unavailable_reason: null,
      error_type: null,
    },
  ],
  findings: [],
  risk_score: 0,
  risk_classification: "LOW RISK",
  verdict: "LOW RISK",
  confidence: {
    score: 82.5,
    level: "HIGH",
    components: {
      check_record_coverage: 1,
      analysis_coverage: 1,
      engine_availability: 1,
      evidence_quality: 0.5,
      finding_reliability: 0.5,
    },
  },
  analyzed_at: "2026-01-01T00:00:00Z",
  reasons: ["No configured indicators were reported."],
  recommended_actions: ["Independently verify unexpected destinations."],
  limitations: ["Analysis uses offline heuristic indicators."],
};

function mockResponse(
  payload: unknown,
  status = 200,
): { ok: boolean; status: number; json: () => Promise<unknown> } {
  return {
    ok: status >= 200 && status < 300,
    status,
    json: vi.fn().mockResolvedValue(payload),
  };
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("analysis API client", () => {
  it("posts the submitted value to the backend contract", async () => {
    vi.spyOn(document, "cookie", "get").mockReturnValue("");
    const fetchMock = vi.fn().mockResolvedValue(mockResponse(responseFixture));
    vi.stubGlobal("fetch", fetchMock);
    const submittedUrl = " https://user:secret@example.com/login ";

    const response = await analyzeUrl(submittedUrl, "anonymous");

    expect(response).toEqual(responseFixture);
    expect(fetchMock).toHaveBeenCalledWith(
      expect.stringMatching(/\/api\/v1\/analyze$/u),
      expect.objectContaining({
        method: "POST",
        body: JSON.stringify({ url: submittedUrl }),
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        redirect: "error",
        referrerPolicy: "no-referrer",
      }),
    );
    expect(response.submitted_url).toBe(responseFixture.submitted_url);
    expect(fetchMock.mock.calls[0][1]).not.toHaveProperty("headers.Authorization");
  });

  it("sends the readable CSRF cookie when session cookies may accompany analysis", async () => {
    vi.spyOn(document, "cookie", "get").mockReturnValue(
      "__Host-phishprint_csrf=session-csrf-token",
    );
    const fetchMock = vi.fn().mockResolvedValue(mockResponse(responseFixture));
    vi.stubGlobal("fetch", fetchMock);

    await expect(analyzeUrl("https://example.com", "authenticated")).resolves.toEqual(
      responseFixture,
    );

    expect(fetchMock).toHaveBeenCalledWith(
      expect.stringMatching(/\/api\/v1\/analyze$/u),
      expect.objectContaining({
        credentials: "include",
        headers: {
          "Content-Type": "application/json",
          "X-CSRFToken": "session-csrf-token",
        },
      }),
    );
  });

  it("fails clearly when an authenticated analysis has no readable CSRF token", async () => {
    vi.spyOn(document, "cookie", "get").mockReturnValue("");
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);

    await expect(
      analyzeUrl("https://example.com", "authenticated"),
    ).rejects.toMatchObject({
      code: "csrf_unavailable",
    });
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("sends the available CSRF token after an anonymous check", async () => {
    vi.spyOn(document, "cookie", "get").mockReturnValue(
      "__Host-phishprint_csrf=unused-anonymous-token",
    );
    const fetchMock = vi.fn().mockResolvedValue(mockResponse(responseFixture));
    vi.stubGlobal("fetch", fetchMock);

    await analyzeUrl("https://example.com", "anonymous");

    expect(fetchMock).toHaveBeenCalledWith(
      expect.stringMatching(/\/api\/v1\/analyze$/u),
      expect.objectContaining({
        credentials: "include",
        headers: {
          "Content-Type": "application/json",
          "X-CSRFToken": "unused-anonymous-token",
        },
      }),
    );
  });

  it("preserves backend inconclusive outcomes", async () => {
    const inconclusive = {
      ...responseFixture,
      analysis_status: "inconclusive",
      verdict: "INCONCLUSIVE",
    } satisfies AnalysisResponse;
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(mockResponse(inconclusive)));

    await expect(analyzeUrl("https://example.com")).resolves.toMatchObject({
      analysis_status: "inconclusive",
      verdict: "INCONCLUSIVE",
    });
  });

  it("maps backend validation errors without exposing submitted URL content", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        mockResponse(
          {
            detail: {
              code: "invalid_url",
              message: "The submitted value is not a valid supported HTTP(S) URL.",
              errors: ["unsupported_scheme"],
            },
          },
          422,
        ),
      ),
    );

    const submittedUrl = "ftp://user:private@example.com";
    await expect(analyzeUrl(submittedUrl)).rejects.toMatchObject({
      name: "AnalysisApiError",
      code: "invalid_url",
      status: 422,
      errors: ["unsupported_scheme"],
    });
  });

  it("uses a safe error for API connection failures", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new Error("network detail")));

    const submittedUrl = "https://user:private@example.com";
    const error = await analyzeUrl(submittedUrl).catch((reason: unknown) => reason);

    expect(error).toBeInstanceOf(AnalysisApiError);
    expect(error).toMatchObject({
      name: "AnalysisApiError",
      code: "connection_error",
    });
    expect((error as Error).message).not.toContain("private");
  });

  it("maps server errors without trusting the URL or inventing a result", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        mockResponse(
          {
            detail: {
              code: "analysis_result_unavailable",
              message: "A risk assessment could not be produced.",
              errors: [],
            },
          },
          500,
        ),
      ),
    );

    await expect(analyzeUrl("https://example.com")).rejects.toMatchObject({
      name: "AnalysisApiError",
      code: "analysis_result_unavailable",
      status: 500,
    });
  });

  it("rejects malformed success payloads rather than inventing fields", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(mockResponse({})));

    await expect(analyzeUrl("https://example.com")).rejects.toMatchObject({
      name: "AnalysisApiError",
      code: "invalid_response",
    });
  });

  it.each([
    ["", "Enter a URL to investigate."],
    ["ftp://example.com", "Only HTTP and HTTPS URLs are supported."],
    ["https://example.com/a b", "The URL cannot contain internal whitespace or control characters."],
    ["https://example.com\\path", "The URL cannot contain backslashes."],
    ["https://example.com:invalid", "Enter a valid URL beginning with http:// or https://."],
  ])("validates URL input without submitting invalid values", (url, expected) => {
    expect(validateSubmittedUrl(url)).toBe(expected);
  });

  it("accepts supported internationalized URLs and outer whitespace", () => {
    expect(validateSubmittedUrl("  https://例え.テスト/path  ")).toBeNull();
  });
});

import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as authApi from "./api/auth";
import * as analysisApi from "./api/analysis";
import * as historyApi from "./api/history";
import type { AnalysisResponse } from "./api/analysis";
import type { AnalysisHistorySummary } from "./api/history";
import App from "./App";

afterEach(() => {
  cleanup();
});

const recentDashboardRecord: AnalysisHistorySummary = {
  analysis_id: "87654321-4321-8765-4321-876543218765",
  submitted_url: "https://example.com/account",
  normalized_url: "https://example.com/account",
  risk_score: 24,
  risk_classification: "MEDIUM RISK",
  verdict: "MEDIUM RISK",
  confidence_score: 90,
  confidence_level: "HIGH",
  analysis_status: "completed",
  analyzed_at: "2026-01-02T00:00:00Z",
  created_at: "2026-01-02T00:00:00Z",
};

function makeAnalysis(
  overrides: Partial<AnalysisResponse> = {},
): AnalysisResponse {
  return {
    analysis_id: "12345678-1234-5678-1234-567812345678",
    submitted_url: "https://example.com/login",
    normalized_url: "https://example.com/login",
    input_status: "valid",
    analysis_status: "completed",
    engine_results: [
      {
        engine: "domain_intelligence",
        status: "completed_with_findings",
        finding_count: 1,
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
    findings: [
      {
        rule_id: "domain.test_indicator",
        category: "domain_structure",
        severity: "high",
        confidence: 0.9,
        title: "Test domain indicator",
        description: "A test indicator with a clear evidence source.",
        evidence: ["hostname contained an investigated token"],
        recommended_action: "Review the destination before interacting.",
        source_engines: ["domain_intelligence"],
        severity_weight: 50,
        evidence_quality: 0.7,
        score_contribution: 35,
        duplicate_count: 0,
        aggregation_notes: [],
      },
    ],
    risk_score: 35,
    risk_classification: "MEDIUM RISK",
    verdict: "MEDIUM RISK",
    confidence: {
      score: 90,
      level: "HIGH",
      components: {
        check_record_coverage: 1,
        analysis_coverage: 1,
        engine_availability: 1,
        evidence_quality: 0.7,
        finding_reliability: 0.9,
      },
    },
    analyzed_at: "2026-01-01T00:00:00Z",
    reasons: ["A test rule contributed to the score."],
    recommended_actions: ["Review the destination before interacting."],
    limitations: ["Analysis uses offline heuristic indicators."],
    ...overrides,
  };
}

describe("PHISHPRINT analysis workflow", () => {
  beforeEach(() => {
    window.history.replaceState(null, "", "/");
    vi.spyOn(authApi, "getCurrentUser").mockResolvedValue(null);
    vi.spyOn(analysisApi, "analyzeUrl").mockResolvedValue(makeAnalysis());
  });

  it("renders the enabled branded URL analysis form", async () => {
    render(<App />);

    expect(
      screen.getByRole("heading", {
        name: "Trust the signal. Expose the threat.",
      }),
    ).toBeInTheDocument();
    expect(screen.getByLabelText("URL to investigate")).toBeEnabled();
    expect(screen.getByRole("button", { name: "Analyze URL" })).toBeEnabled();
    expect(screen.getByRole("main")).toHaveAttribute("id", "main-content");
    expect(screen.getByText(/without opening the destination/u)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "How it works" })).toHaveAttribute(
      "href",
      "#how-it-works",
    );
    expect(screen.getByText(/Browse and reopen saved investigations from History/u)).toBeInTheDocument();
    expect(screen.getAllByRole("link", { name: "Sign in" })).toHaveLength(2);
    expect(screen.getAllByRole("link", { name: "Create account" })).toHaveLength(2);
    expect(await screen.findByText("Public analysis")).toBeInTheDocument();
  });

  it("provides an accessible mobile navigation toggle for account links", async () => {
    render(<App />);
    const menuButton = screen.getByRole("button", { name: "Open navigation" });
    const navigation = screen.getByRole("navigation", {
      name: "Primary navigation",
    });

    expect(menuButton).toHaveAttribute("aria-expanded", "false");
    expect(menuButton).toHaveAttribute("aria-controls", "primary-navigation");
    fireEvent.click(menuButton);
    expect(
      screen.getByRole("button", { name: "Close navigation" }),
    ).toHaveAttribute("aria-expanded", "true");
    fireEvent.click(within(navigation).getByRole("link", { name: "Sign in" }));
    expect(
      screen.getByRole("button", { name: "Open navigation" }),
    ).toHaveAttribute("aria-expanded", "false");
  });

  it("submits a valid URL and renders backend-provided findings", async () => {
    render(<App />);
    expect(await screen.findByText("Public analysis")).toBeInTheDocument();
    const input = screen.getByLabelText("URL to investigate");
    fireEvent.change(input, {
      target: { value: "https://example.com/login" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Analyze URL" }));

    expect(await screen.findByText("Analysis completed")).toBeInTheDocument();
    expect(screen.getAllByText("35.00")).toHaveLength(2);
    expect(screen.getByText("Test domain indicator")).toBeInTheDocument();
    expect(
      screen.getByText("hostname contained an investigated token"),
    ).toBeInTheDocument();
    expect(analysisApi.analyzeUrl).toHaveBeenCalledWith(
      "https://example.com/login",
      "anonymous",
    );
  });

  it("supports form submission from the keyboard", async () => {
    render(<App />);
    const input = screen.getByLabelText("URL to investigate");
    fireEvent.change(input, {
      target: { value: "https://example.com/" },
    });
    fireEvent.submit(screen.getByRole("form", { name: "URL analysis" }));

    expect(await screen.findByText("Analysis completed")).toBeInTheDocument();
    expect(analysisApi.analyzeUrl).toHaveBeenCalledWith(
      "https://example.com/",
      expect.any(String),
    );
  });

  it("uses only the server-verified session status for authenticated analysis", async () => {
    vi.spyOn(authApi, "getCurrentUser").mockResolvedValue({
      id: "12345678-1234-5678-1234-567812345678",
      username: "analyst01",
      created_at: "2026-01-01T00:00:00Z",
      disabled: false,
    });
    render(<App />);
    expect(await screen.findByText("analyst01")).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("URL to investigate"), {
      target: { value: "https://example.com/login" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Analyze URL" }));

    expect(await screen.findByText("Analysis completed")).toBeInTheDocument();
    expect(analysisApi.analyzeUrl).toHaveBeenCalledWith(
      "https://example.com/login",
      "authenticated",
    );
  });

  it("rejects invalid URLs before making an API request", async () => {
    render(<App />);
    fireEvent.change(screen.getByLabelText("URL to investigate"), {
      target: { value: "ftp://example.com" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Analyze URL" }));

    expect(
      await screen.findByText("Only HTTP and HTTPS URLs are supported."),
    ).toBeInTheDocument();
    expect(analysisApi.analyzeUrl).not.toHaveBeenCalled();
  });

  it("shows loading state and disables duplicate submissions", async () => {
    let resolveRequest!: (result: AnalysisResponse) => void;
    vi.spyOn(analysisApi, "analyzeUrl").mockReturnValue(
      new Promise((resolve) => {
        resolveRequest = resolve;
      }),
    );
    render(<App />);
    fireEvent.change(screen.getByLabelText("URL to investigate"), {
      target: { value: "https://example.com/" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Analyze URL" }));

    expect(screen.getByRole("status")).toHaveTextContent(
      "Checking URL structure and configured signals",
    );
    expect(screen.getByRole("button", { name: "Analyzing…" })).toBeDisabled();

    resolveRequest(makeAnalysis());
    expect(await screen.findByText("Analysis completed")).toBeInTheDocument();
    await waitFor(() => {
      expect(screen.getByLabelText("URL to investigate")).toBeEnabled();
    });
  });

  it("renders inconclusive results and unavailable engine states", async () => {
    vi.spyOn(analysisApi, "analyzeUrl").mockResolvedValue(
      makeAnalysis({
        analysis_status: "inconclusive",
        verdict: "INCONCLUSIVE",
        risk_classification: "LOW RISK",
        engine_results: [
          {
            engine: "domain_intelligence",
            status: "unavailable",
            finding_count: 0,
            unavailable_reason: "engine_failure",
            error_type: "RuntimeError",
          },
          {
            engine: "url_obfuscation",
            status: "completed_no_findings",
            finding_count: 0,
            unavailable_reason: null,
            error_type: null,
          },
        ],
      }),
    );
    render(<App />);
    fireEvent.change(screen.getByLabelText("URL to investigate"), {
      target: { value: "https://example.com/" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Analyze URL" }));

    expect(
      await screen.findByText("Analysis is inconclusive"),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/Final verdict: INCONCLUSIVE/u),
    ).toBeInTheDocument();
    expect(screen.getByText("Engine failure · RuntimeError")).toBeInTheDocument();
    expect(
      screen.getByText(/This score is provisional/),
    ).toBeInTheDocument();
  });

  it("shows API failures and allows retry", async () => {
    vi.spyOn(analysisApi, "analyzeUrl")
      .mockRejectedValueOnce(
        new analysisApi.AnalysisApiError(
          "Could not connect to the PHISHPRINT API. Check the backend and try again.",
          "connection_error",
        ),
      )
      .mockResolvedValueOnce(makeAnalysis());
    render(<App />);
    fireEvent.change(screen.getByLabelText("URL to investigate"), {
      target: { value: "https://example.com/" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Analyze URL" }));

    expect(
      await screen.findByRole("heading", { name: "API connection unavailable" }),
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Retry analysis" }));

    expect(await screen.findByText("Analysis completed")).toBeInTheDocument();
    expect(analysisApi.analyzeUrl).toHaveBeenCalledTimes(2);
  });

  it("shows backend validation errors without offering a pointless retry", async () => {
    vi.spyOn(analysisApi, "analyzeUrl").mockRejectedValue(
      new analysisApi.AnalysisApiError(
        "The submitted value is not a valid supported HTTP(S) URL.",
        "invalid_url",
        422,
        ["unsupported_scheme"],
      ),
    );
    render(<App />);
    fireEvent.change(screen.getByLabelText("URL to investigate"), {
      target: { value: "https://example.com/" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Analyze URL" }));

    expect(
      await screen.findByRole("heading", { name: "URL could not be analyzed" }),
    ).toBeInTheDocument();
    expect(
      screen.getByText("Only HTTP and HTTPS URLs are supported."),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Retry analysis" }),
    ).not.toBeInTheDocument();
  });

  it("shows server errors and offers retry", async () => {
    vi.spyOn(analysisApi, "analyzeUrl").mockRejectedValue(
      new analysisApi.AnalysisApiError(
        "A risk assessment could not be produced.",
        "analysis_result_unavailable",
        500,
      ),
    );
    render(<App />);
    fireEvent.change(screen.getByLabelText("URL to investigate"), {
      target: { value: "https://example.com/" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Analyze URL" }));

    expect(
      await screen.findByRole("heading", { name: "Analysis request failed" }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: "Retry analysis" }),
    ).toBeInTheDocument();
  });

  it("redirects unauthenticated users away from protected routes", async () => {
    window.history.replaceState(null, "", "/history");

    render(<App />);

    expect(
      await screen.findByRole("heading", { name: "Welcome back" }),
    ).toBeInTheDocument();
    expect(window.location.pathname).toBe("/login");
  });

  it("renders dashboard data from authenticated history and account APIs", async () => {
    vi.mocked(authApi.getCurrentUser).mockResolvedValue({
      id: "12345678-1234-5678-1234-567812345678",
      username: "analyst01",
      created_at: "2026-01-01T00:00:00Z",
      disabled: false,
    });
    vi.spyOn(historyApi, "getAnalysisHistory").mockImplementation(
      async (limit = 10, offset = 0, filters = {}) => {
        const total =
          filters.analysis_status === "inconclusive"
            ? 1
            : filters.risk_classification === "LOW RISK"
              ? 1
              : filters.risk_classification === "MEDIUM RISK"
                ? 2
                : filters.risk_classification === "HIGH RISK"
                  ? 0
                  : 4;
        const items =
          !filters.analysis_status && !filters.risk_classification
            ? [recentDashboardRecord]
            : [];
        return { items, total, limit, offset };
      },
    );
    window.history.replaceState(null, "", "/dashboard");

    render(<App />);

    expect(
      await screen.findByRole("heading", { name: "Welcome, analyst01" }),
    ).toBeInTheDocument();
    expect(
      await screen.findByRole("region", { name: "Total saved investigations" }),
    ).toHaveTextContent("4");

    const distribution = screen.getByRole("region", {
      name: "Risk distribution",
    });
    expect(distribution).toHaveTextContent(
      "Low risk1Medium risk2High risk0Inconclusive1",
    );

    const recent = screen.getByRole("region", {
      name: "Recent investigations",
    });
    expect(recent).toHaveTextContent("MEDIUM RISK");
    expect(recent).toHaveTextContent("24.00");
    expect(
      within(recent).getByRole("link", { name: "Details" }),
    ).toHaveAttribute("href", `/history/${recentDashboardRecord.analysis_id}`);
    expect(
      screen.getByRole("link", { name: "Analyze a URL" }),
    ).toHaveAttribute("href", "/analyze");
    expect(
      screen.getByRole("link", { name: "Analysis history" }),
    ).toHaveAttribute("href", "/history");
    expect(
      screen.getByRole("region", { name: "Account summary" }),
    ).toHaveTextContent("analyst01");
    expect(historyApi.getAnalysisHistory).toHaveBeenCalledTimes(5);
  });

  it("renders a useful fallback for unknown routes", () => {
    window.history.replaceState(null, "", "/unregistered-screen");

    render(<App />);

    expect(
      screen.getByRole("heading", { name: "Page not found" }),
    ).toBeInTheDocument();
  });
});

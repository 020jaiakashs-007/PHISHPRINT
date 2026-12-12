import {
  cleanup,
  fireEvent,
  render,
  screen,
} from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as authApi from "../api/auth";
import * as historyApi from "../api/history";
import type {
  AnalysisHistoryDetail,
  AnalysisHistoryPage,
  AnalysisHistorySummary,
} from "../api/history";
import App from "../App";

const user = {
  id: "12345678-1234-5678-1234-567812345678",
  username: "analyst01",
  created_at: "2026-01-01T00:00:00Z",
  disabled: false,
};

const record: AnalysisHistorySummary = {
  analysis_id: "12345678-1234-5678-1234-567812345678",
  submitted_url: "https://example.com/account",
  normalized_url: "https://example.com/account",
  risk_score: 62.5,
  risk_classification: "HIGH RISK",
  verdict: "HIGH RISK",
  confidence_score: 88,
  confidence_level: "HIGH",
  analysis_status: "completed",
  analyzed_at: "2026-01-01T00:00:00Z",
  created_at: "2026-01-01T00:00:00Z",
};

const detail: AnalysisHistoryDetail = {
  ...record,
  confidence_components: {
    check_record_coverage: 1,
    analysis_coverage: 1,
    engine_availability: 1,
    evidence_quality: 0.8,
    finding_reliability: 0.9,
  },
  reasons: ["A finding contributed to the assessment."],
  recommended_actions: ["Review the destination independently."],
  limitations: ["Analysis uses configured offline checks."],
  engine_checks: [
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
      position: 0,
      rule_id: "domain.test_indicator",
      category: "domain_structure",
      severity: "high",
      confidence: 0.9,
      title: "Suspicious domain indicator",
      description: "A backend-provided finding description.",
      evidence: ["A backend-provided evidence item."],
      recommended_action: "Review the destination independently.",
      source_engines: ["domain_intelligence"],
      severity_weight: 50,
      evidence_quality: 0.8,
      score_contribution: 40,
      duplicate_count: 0,
      aggregation_notes: [],
    },
  ],
};

function historyPage(
  items: AnalysisHistorySummary[],
  total = items.length,
  offset = 0,
): AnalysisHistoryPage {
  return { items, total, limit: 10, offset };
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

beforeEach(() => {
  window.history.replaceState(null, "", "/history");
  vi.spyOn(authApi, "getCurrentUser").mockResolvedValue(user);
  vi.spyOn(historyApi, "getAnalysisHistory").mockResolvedValue(
    historyPage([record], 1),
  );
  vi.spyOn(historyApi, "getAnalysisHistoryDetail").mockResolvedValue(detail);
});

describe("analysis history workspace", () => {
  it("shows account details and uses the existing sign-out flow", async () => {
    vi.spyOn(authApi, "logoutUser").mockResolvedValue();
    window.history.replaceState(null, "", "/account");
    render(<App />);

    expect(await screen.findByText(user.id)).toBeInTheDocument();
    expect(screen.getByText("Server-managed access")).toBeInTheDocument();
    expect(
      screen.getByText(/not stored in browser storage/u),
    ).toBeInTheDocument();
    fireEvent.click(screen.getAllByRole("button", { name: "Sign out" })[1]);

    expect(await screen.findByRole("heading", { name: "Welcome back" })).toBeInTheDocument();
    expect(authApi.logoutUser).toHaveBeenCalledOnce();
  });

  it("lists saved investigations and loads the next API page", async () => {
    vi.mocked(historyApi.getAnalysisHistory)
      .mockResolvedValueOnce(historyPage([record], 11))
      .mockResolvedValueOnce(
        historyPage(
          [{ ...record, analysis_id: "second-analysis", submitted_url: "https://example.org/" }],
          11,
          10,
        ),
      );
    render(<App />);

    expect(await screen.findByText(record.submitted_url)).toBeInTheDocument();
    expect(screen.getByText("HIGH RISK")).toBeInTheDocument();
    expect(await screen.findByText("62.50")).toBeInTheDocument();
    expect(historyApi.getAnalysisHistory).toHaveBeenCalledWith(10, 0, {});

    fireEvent.click(screen.getByRole("button", { name: "Next" }));
    expect(
      await screen.findByText("https://example.org/"),
    ).toBeInTheDocument();
    expect(historyApi.getAnalysisHistory).toHaveBeenLastCalledWith(10, 10, {});
  });

  it("loads and renders detail fields from the API", async () => {
    window.history.replaceState(null, "", `/history/${record.analysis_id}`);
    render(<App />);

    expect(
      await screen.findByRole("heading", { name: "Analysis details" }),
    ).toBeInTheDocument();
    expect(await screen.findAllByText("62.50")).toHaveLength(2);
    expect(
      await screen.findByText("A backend-provided evidence item."),
    ).toBeInTheDocument();
    expect(screen.getByText("Analysis uses configured offline checks.")).toBeInTheDocument();
    expect(historyApi.getAnalysisHistoryDetail).toHaveBeenCalledWith(
      record.analysis_id,
    );
  });

  it("labels an inconclusive classification as provisional", async () => {
    vi.mocked(historyApi.getAnalysisHistoryDetail).mockResolvedValue({
      ...detail,
      risk_classification: "HIGH RISK",
      verdict: "INCONCLUSIVE",
      analysis_status: "inconclusive",
    });
    window.history.replaceState(null, "", `/history/${record.analysis_id}`);
    render(<App />);

    expect(
      await screen.findByText("Provisional risk classification"),
    ).toBeInTheDocument();
    expect(screen.getByText("HIGH RISK")).toHaveClass(
      "history-verdict--neutral",
    );
    expect(screen.getByText("Final verdict: INCONCLUSIVE")).toBeInTheDocument();
    expect(
      screen.getByText("The assessment is inconclusive; its score is provisional."),
    ).toBeInTheDocument();
  });

  it("shows a real empty state when the API returns no saved records", async () => {
    vi.mocked(historyApi.getAnalysisHistory).mockResolvedValue(historyPage([]));
    render(<App />);

    expect(
      await screen.findByRole("heading", {
        name: "No saved investigations yet",
      }),
    ).toBeInTheDocument();
  });

  it("redacts URL credentials, query strings, and fragments in the history list", async () => {
    vi.mocked(historyApi.getAnalysisHistory).mockResolvedValue(
      historyPage([
        {
          ...record,
          submitted_url:
            "https://analyst:secret@example.com/account?token=private#section",
        },
      ]),
    );
    render(<App />);

    expect(
      await screen.findByText(
        "https://example.com/account [query and fragment hidden]",
      ),
    ).toBeInTheDocument();
    expect(screen.queryByText(/secret|private|token=/u)).not.toBeInTheDocument();
  });

  it("applies backend-supported classification filters", async () => {
    render(<App />);
    expect(await screen.findByText(record.submitted_url)).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Risk classification"), {
      target: { value: "HIGH RISK" },
    });

    expect(historyApi.getAnalysisHistory).toHaveBeenLastCalledWith(10, 0, {
      risk_classification: "HIGH RISK",
    });
  });

  it("searches and date-filters only records returned on the current page", async () => {
    const olderRecord = {
      ...record,
      analysis_id: "87654321-4321-8765-4321-876543218765",
      submitted_url: "https://older.example.net/",
      analyzed_at: "2025-12-01T00:00:00Z",
    };
    vi.mocked(historyApi.getAnalysisHistory).mockResolvedValue(
      historyPage([record, olderRecord], 2),
    );
    render(<App />);

    expect(await screen.findByText(record.submitted_url)).toBeInTheDocument();
    expect(screen.getByText(olderRecord.submitted_url)).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Search this page"), {
      target: { value: "example.com" },
    });
    expect(screen.getByText(record.submitted_url)).toBeInTheDocument();
    expect(screen.queryByText(olderRecord.submitted_url)).not.toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("From date"), {
      target: { value: "2026-01-02" },
    });
    expect(
      screen.getByRole("heading", { name: "No investigations match these filters" }),
    ).toBeInTheDocument();
    expect(historyApi.getAnalysisHistory).toHaveBeenCalledTimes(1);
  });

  it("confirms deletion and reloads the history page after success", async () => {
    vi.mocked(historyApi.getAnalysisHistory)
      .mockResolvedValueOnce(historyPage([record], 1))
      .mockResolvedValueOnce(historyPage([], 0));
    vi.spyOn(historyApi, "deleteAnalysisHistory").mockResolvedValue();
    render(<App />);

    expect(await screen.findByText(record.submitted_url)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Delete" }));
    expect(screen.getByRole("group", { name: "Confirm deletion" })).toHaveTextContent(
      "This cannot be undone.",
    );
    fireEvent.click(screen.getByRole("button", { name: "Confirm delete" }));

    expect(
      await screen.findByRole("heading", {
        name: "No saved investigations yet",
      }),
    ).toBeInTheDocument();
    expect(historyApi.deleteAnalysisHistory).toHaveBeenCalledWith(
      record.analysis_id,
    );
    expect(historyApi.getAnalysisHistory).toHaveBeenCalledTimes(2);
  });

  it("shows an error and retries the history request", async () => {
    vi.mocked(historyApi.getAnalysisHistory)
      .mockRejectedValueOnce(new historyApi.HistoryApiError("History unavailable.", "connection_error"))
      .mockResolvedValueOnce(historyPage([record], 1));
    render(<App />);

    expect(
      await screen.findByRole("heading", {
        name: "History could not be loaded",
      }),
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByText(record.submitted_url)).toBeInTheDocument();
  });
});

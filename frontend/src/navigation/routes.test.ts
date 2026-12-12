import { describe, expect, it } from "vitest";
import { requiresAuthentication, resolveRoute } from "./routes";

describe("route resolution", () => {
  it.each([
    ["/login", { name: "login" }],
    ["/register", { name: "register" }],
    ["/dashboard", { name: "dashboard" }],
    ["/analyze", { name: "analyze" }],
    ["/history", { name: "history" }],
    ["/history/analysis-123", { name: "history-detail", analysisId: "analysis-123" }],
    ["/account", { name: "account" }],
  ] as const)("resolves %s", (pathname, expected) => {
    expect(resolveRoute(pathname)).toEqual(expected);
  });

  it("uses the analysis screen as the root fallback and normalizes trailing slashes", () => {
    expect(resolveRoute("/")).toEqual({ name: "analyze" });
    expect(resolveRoute("/analyze/")).toEqual({ name: "analyze" });
  });

  it("rejects unknown paths and encoded path separators in IDs", () => {
    expect(resolveRoute("/not-a-route")).toEqual({
      name: "not-found",
      pathname: "/not-a-route",
    });
    expect(resolveRoute("/history/%2Fprivate")).toEqual({
      name: "not-found",
      pathname: "/history/%2Fprivate",
    });
  });

  it("marks only workspace routes as protected", () => {
    expect(requiresAuthentication(resolveRoute("/analyze"))).toBe(false);
    expect(requiresAuthentication(resolveRoute("/login"))).toBe(false);
    expect(requiresAuthentication(resolveRoute("/dashboard"))).toBe(true);
    expect(requiresAuthentication(resolveRoute("/history"))).toBe(true);
    expect(
      requiresAuthentication(resolveRoute("/history/analysis-123")),
    ).toBe(true);
    expect(requiresAuthentication(resolveRoute("/account"))).toBe(true);
  });
});

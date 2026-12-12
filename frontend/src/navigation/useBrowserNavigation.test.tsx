import { act, renderHook, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it } from "vitest";
import { useBrowserNavigation } from "./useBrowserNavigation";

beforeEach(() => {
  window.history.replaceState(null, "", "/analyze");
});

describe("browser navigation", () => {
  it("pushes routes and responds to browser back and forward events", async () => {
    const { result } = renderHook(() => useBrowserNavigation());

    act(() => result.current.navigate("/dashboard"));
    expect(result.current.pathname).toBe("/dashboard");

    act(() => window.history.back());
    await waitFor(() => expect(result.current.pathname).toBe("/analyze"));

    act(() => window.history.forward());
    await waitFor(() => expect(result.current.pathname).toBe("/dashboard"));
  });

  it("rejects cross-origin navigation destinations", () => {
    const { result } = renderHook(() => useBrowserNavigation());

    expect(() => result.current.navigate("https://evil.example/")).toThrow(
      "Navigation destinations must be same-origin paths.",
    );
    expect(window.location.pathname).toBe("/analyze");
  });
});

import { afterEach, describe, expect, it, vi } from "vitest";
import {
  getCurrentUser,
  loginUser,
  type AuthUser,
  validatePassword,
  validateUsername,
} from "./auth";

const userFixture: AuthUser = {
  id: "12345678-1234-5678-1234-567812345678",
  username: "analyst01",
  created_at: "2026-01-01T00:00:00Z",
  disabled: false,
};

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("authentication API client", () => {
  it.each([
    ["a".repeat(3), null],
    ["A".repeat(32), null],
    ["a".repeat(33), "Usernames must contain no more than 32 characters."],
    ["ab", "Usernames must contain at least 3 characters."],
    ["a".repeat(65), "Usernames must be 64 characters or fewer."],
    ["-analyst", "Use letters, digits, periods, underscores, or hyphens; begin with a letter or digit."],
    ["analyst name", "Use letters, digits, periods, underscores, or hyphens; begin with a letter or digit."],
    ["analysté", "Usernames must use ASCII characters."],
  ] as const)("validates username %j against backend rules", (username, error) => {
    expect(validateUsername(username)).toBe(error);
  });

  it("normalizes surrounding ASCII whitespace before checking username rules", () => {
    expect(validateUsername("  Analyst_01  ")).toBeNull();
  });

  it.each([
    ["a".repeat(11), "register", "Passwords must contain at least 12 characters."],
    ["a".repeat(12), "register", null],
    ["a".repeat(128), "register", null],
    ["a".repeat(129), "register", "Passwords must contain no more than 128 characters."],
    ["a".repeat(129), "login", "Passwords must contain no more than 128 characters."],
  ] as const)("validates password length %i in %s mode", (password, mode, error) => {
    expect(validatePassword(password, mode)).toBe(error);
  });

  it("counts password Unicode code points like the backend", () => {
    expect(validatePassword("😀".repeat(12), "register")).toBeNull();
  });

  it("treats the server's 401 response as an anonymous session", async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: false,
      status: 401,
      json: vi.fn(),
    });
    vi.stubGlobal("fetch", fetchMock);

    await expect(getCurrentUser()).resolves.toBeNull();
    expect(fetchMock).toHaveBeenCalledWith(
      "/api/v1/auth/me",
      expect.objectContaining({
        credentials: "include",
        redirect: "error",
        referrerPolicy: "no-referrer",
      }),
    );
  });

  it("sends the signed CSRF cookie value on login without browser token storage", async () => {
    vi.spyOn(document, "cookie", "get").mockReturnValue(
      "__Host-phishprint_csrf=csrf-value",
    );
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce({ ok: true, status: 204 })
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: vi.fn().mockResolvedValue(userFixture),
      });
    vi.stubGlobal("fetch", fetchMock);

    await expect(loginUser("analyst01", "correct horse battery")).resolves.toEqual(
      userFixture,
    );

    expect(fetchMock).toHaveBeenNthCalledWith(
      1,
      "/api/v1/auth/csrf",
      expect.objectContaining({ credentials: "include" }),
    );
    expect(fetchMock).toHaveBeenNthCalledWith(
      2,
      "/api/v1/auth/login",
      expect.objectContaining({
        credentials: "include",
        headers: {
          "Content-Type": "application/json",
          "X-CSRFToken": "csrf-value",
        },
      }),
    );
    expect(window.localStorage.length).toBe(0);
    expect(window.sessionStorage.length).toBe(0);
  });
});

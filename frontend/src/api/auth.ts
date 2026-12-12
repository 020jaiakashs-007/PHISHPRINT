export interface AuthUser {
  id: string;
  username: string;
  created_at: string;
  disabled: boolean;
}

interface AuthErrorPayload {
  detail?: {
    code?: string;
  };
}

const AUTH_PATH = "/api/v1/auth";
const CSRF_COOKIE_NAME = "__Host-phishprint_csrf";
const CSRF_HEADER_NAME = "X-CSRFToken";
const USERNAME_PATTERN = /^[a-z0-9][a-z0-9._-]{2,31}$/u;

export function validateUsername(value: string): string | null {
  if (!/^[\x00-\x7f]*$/u.test(value)) {
    return "Usernames must use ASCII characters.";
  }
  if (value.length > 64) {
    return "Usernames must be 64 characters or fewer.";
  }

  const normalized = value.trim().toLowerCase();
  if (normalized.length < 3) {
    return "Usernames must contain at least 3 characters.";
  }
  if (normalized.length > 32) {
    return "Usernames must contain no more than 32 characters.";
  }
  if (!USERNAME_PATTERN.test(normalized)) {
    return "Use letters, digits, periods, underscores, or hyphens; begin with a letter or digit.";
  }
  return null;
}

export function validatePassword(
  value: string,
  mode: "login" | "register",
): string | null {
  const length = Array.from(value).length;
  if (length === 0) return "Enter your password.";
  if (mode === "register" && length < 12) {
    return "Passwords must contain at least 12 characters.";
  }
  if (length > 128) {
    return "Passwords must contain no more than 128 characters.";
  }
  return null;
}

export class AuthApiError extends Error {
  constructor(
    message: string,
    readonly code: string,
    readonly status?: number,
  ) {
    super(message);
    this.name = "AuthApiError";
  }
}

function apiUrl(path: string): string {
  const configuredBase =
    import.meta.env.VITE_PHISHPRINT_API_BASE_URL?.replace(/\/+$/u, "") ?? "";
  return `${configuredBase}${AUTH_PATH}${path}`;
}

function safeMessage(code: string | undefined, status: number): string {
  if (code === "invalid_credentials") {
    return "The username or password is incorrect.";
  }
  if (code === "username_unavailable") {
    return "That username is unavailable.";
  }
  if (code === "rate_limited" || status === 429) {
    return "Too many attempts. Try again shortly.";
  }
  if (status === 422) {
    return "Check the username and password requirements and try again.";
  }
  if (status >= 500) {
    return "Authentication is temporarily unavailable.";
  }
  return "The authentication request could not be completed.";
}

async function responseError(response: Response): Promise<AuthApiError> {
  let payload: AuthErrorPayload = {};
  try {
    payload = (await response.json()) as AuthErrorPayload;
  } catch {
    // Error bodies are optional; do not expose response or request contents.
  }
  const code =
    payload.detail && typeof payload.detail.code === "string"
      ? payload.detail.code
      : "authentication_error";
  return new AuthApiError(safeMessage(code, response.status), code, response.status);
}

async function request(
  path: string,
  init: RequestInit = {},
): Promise<Response> {
  try {
    return await fetch(apiUrl(path), {
      ...init,
      credentials: "include",
      redirect: "error",
      referrerPolicy: "no-referrer",
    });
  } catch {
    throw new AuthApiError(
      "Could not connect to the PHISHPRINT API. Check the backend and try again.",
      "connection_error",
    );
  }
}

export function readCsrfCookie(): string | null {
  if (typeof document === "undefined") return null;
  const cookie = document.cookie
    .split(";")
    .map((part) => part.trim())
    .find((part) => part.startsWith(`${CSRF_COOKIE_NAME}=`));
  return cookie?.slice(CSRF_COOKIE_NAME.length + 1) || null;
}

async function getCsrfToken(): Promise<string> {
  const response = await request("/csrf");
  if (!response.ok) throw await responseError(response);

  const token = readCsrfCookie();
  if (!token) {
    throw new AuthApiError(
      "The security token could not be initialized. Check the browser and API origin configuration.",
      "csrf_unavailable",
      response.status,
    );
  }
  return token;
}

async function mutateUser(
  path: "/register" | "/login",
  username: string,
  password: string,
): Promise<AuthUser> {
  const csrfToken = await getCsrfToken();
  const response = await request(path, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      [CSRF_HEADER_NAME]: csrfToken,
    },
    body: JSON.stringify({ username, password }),
  });
  if (!response.ok) throw await responseError(response);

  let payload: unknown;
  try {
    payload = await response.json();
  } catch {
    throw new AuthApiError(
      "The PHISHPRINT API returned an unreadable response.",
      "invalid_response",
      response.status,
    );
  }
  if (!isAuthUser(payload)) {
    throw new AuthApiError(
      "The PHISHPRINT API returned an unexpected account response.",
      "invalid_response",
      response.status,
    );
  }
  return payload;
}

export async function getCurrentUser(): Promise<AuthUser | null> {
  const response = await request("/me");
  if (response.status === 401) return null;
  if (!response.ok) throw await responseError(response);

  let payload: unknown;
  try {
    payload = await response.json();
  } catch {
    throw new AuthApiError(
      "The PHISHPRINT API returned an unreadable session response.",
      "invalid_response",
      response.status,
    );
  }
  if (!isAuthUser(payload)) {
    throw new AuthApiError(
      "The PHISHPRINT API returned an unexpected session response.",
      "invalid_response",
      response.status,
    );
  }
  return payload;
}

export function registerUser(
  username: string,
  password: string,
): Promise<AuthUser> {
  return mutateUser("/register", username, password);
}

export function loginUser(
  username: string,
  password: string,
): Promise<AuthUser> {
  return mutateUser("/login", username, password);
}

export async function logoutUser(): Promise<void> {
  const csrfToken = await getCsrfToken();
  const response = await request("/logout", {
    method: "POST",
    headers: { [CSRF_HEADER_NAME]: csrfToken },
  });
  if (!response.ok) throw await responseError(response);
}

function isAuthUser(value: unknown): value is AuthUser {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const user = value as Record<string, unknown>;
  return (
    typeof user.id === "string" &&
    typeof user.username === "string" &&
    typeof user.created_at === "string" &&
    Number.isFinite(Date.parse(user.created_at)) &&
    typeof user.disabled === "boolean"
  );
}

import { useState, type FormEvent } from "react";
import {
  AuthApiError,
  validatePassword,
  validateUsername,
} from "../api/auth";
import { AppLink } from "../components/AppLink";
import {
  Button,
  ErrorState,
  PageContainer,
  PageHeading,
  TextField,
} from "../components/ui";

interface AuthPageProps {
  mode: "login" | "register";
  navigate: (to: string) => void;
  onLogin: (username: string, password: string) => Promise<void>;
  onRegister: (username: string, password: string) => Promise<void>;
}

export function AuthPage({
  mode,
  navigate,
  onLogin,
  onRegister,
}: AuthPageProps) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [confirmation, setConfirmation] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [usernameError, setUsernameError] = useState<string | null>(null);
  const [passwordError, setPasswordError] = useState<string | null>(null);
  const [confirmationError, setConfirmationError] = useState<string | null>(null);
  const [success, setSuccess] = useState(false);
  const [isSubmitting, setIsSubmitting] = useState(false);
  const isRegister = mode === "register";

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    setSuccess(false);
    const nextUsernameError = validateUsername(username);
    const nextPasswordError = validatePassword(password, mode);
    const nextConfirmationError =
      isRegister && password !== confirmation
        ? "The password entries do not match."
        : null;
    setUsernameError(nextUsernameError);
    setPasswordError(nextPasswordError);
    setConfirmationError(nextConfirmationError);
    if (nextUsernameError || nextPasswordError || nextConfirmationError) {
      return;
    }

    setIsSubmitting(true);
    try {
      if (isRegister) {
        await onRegister(username, password);
        setSuccess(true);
      } else {
        await onLogin(username, password);
      }
    } catch (reason) {
      setError(
        reason instanceof AuthApiError
          ? reason.message
          : "The authentication request could not be completed.",
      );
    } finally {
      setIsSubmitting(false);
    }
  }

  return (
    <PageContainer className="auth-page" id="main-content">
      <section className="auth-panel" aria-labelledby="auth-title">
        <PageHeading
          id="auth-title"
          eyebrow={isRegister ? "Create your workspace access" : "Secure sign in"}
          title={isRegister ? "Create account" : "Welcome back"}
          description={
            isRegister
              ? "Create a PHISHPRINT account to use protected workspace features."
              : "Sign in to access your protected PHISHPRINT workspace."
          }
        />

        <form
          className="auth-form"
          aria-label={isRegister ? "Create account" : "Sign in"}
          noValidate
          onSubmit={(event) => void handleSubmit(event)}
        >
          <TextField
            autoComplete="username"
            error={usernameError}
            label="Username"
            maxLength={64}
            minLength={isRegister ? 3 : undefined}
            name="username"
            onChange={(event) => {
              setUsername(event.target.value);
              setUsernameError(null);
            }}
            required
            value={username}
          />
          <TextField
            autoComplete={isRegister ? "new-password" : "current-password"}
            hint={isRegister ? "Use 12–128 characters." : undefined}
            error={passwordError}
            label="Password"
            maxLength={256}
            minLength={isRegister ? 12 : undefined}
            name="password"
            onChange={(event) => {
              setPassword(event.target.value);
              setPasswordError(null);
              setConfirmationError(null);
            }}
            required
            type="password"
            value={password}
          />
          {isRegister && (
            <TextField
              autoComplete="new-password"
              error={confirmationError}
              label="Confirm password"
              maxLength={256}
              name="password-confirmation"
              onChange={(event) => {
                setConfirmation(event.target.value);
                setConfirmationError(null);
              }}
              required
              type="password"
              value={confirmation}
            />
          )}

          {error && (
            <ErrorState title="Authentication could not be completed" message={error} />
          )}
          {success && (
            <p className="auth-success" role="status">
              Account created. Sign in to start using your workspace.
            </p>
          )}

          <Button className="auth-submit" disabled={isSubmitting} type="submit">
            {isSubmitting
              ? isRegister
                ? "Creating account…"
                : "Signing in…"
              : isRegister
                ? "Create account"
                : "Sign in"}
          </Button>
        </form>

        <p className="auth-switch">
          {isRegister ? "Already have an account?" : "New to PHISHPRINT?"}{" "}
          <AppLink
            to={isRegister ? "/login" : "/register"}
            navigate={navigate}
            className="text-accent-text underline-offset-4 hover:underline"
          >
            {isRegister ? "Sign in" : "Create account"}
          </AppLink>
        </p>
        <p className="auth-security-note">
          Your session is managed by the server. PHISHPRINT does not store
          authentication tokens in browser storage.
        </p>
      </section>
    </PageContainer>
  );
}

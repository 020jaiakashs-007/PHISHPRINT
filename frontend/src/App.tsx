import {
  useCallback,
  useEffect,
  useRef,
  useState,
  type ReactNode,
} from "react";
import {
  AuthApiError,
  getCurrentUser,
  loginUser,
  logoutUser,
  registerUser,
  type AuthUser,
} from "./api/auth";
import { AppLayout } from "./components/AppLayout";
import { ErrorState, LoadingState, PageContainer } from "./components/ui";
import { AuthPage } from "./pages/AuthPage";
import AnalyzePage from "./pages/AnalyzePage";
import { NotFoundPage, WorkspacePage } from "./pages/WorkspacePages";
import {
  requiresAuthentication,
  resolveRoute,
} from "./navigation/routes";
import { useBrowserNavigation } from "./navigation/useBrowserNavigation";

type AuthState =
  | { status: "checking" }
  | { status: "anonymous" }
  | { status: "authenticated"; user: AuthUser }
  | { status: "error"; message: string };

function errorMessage(error: unknown): string {
  return error instanceof AuthApiError
    ? error.message
    : "The authentication request could not be completed.";
}

export default function App() {
  const { pathname, navigate } = useBrowserNavigation();
  const route = resolveRoute(pathname);
  const [authState, setAuthState] = useState<AuthState>({ status: "checking" });
  const [logoutError, setLogoutError] = useState<string | null>(null);
  const sessionRequestId = useRef(0);

  const refreshSession = useCallback(async () => {
    const requestId = ++sessionRequestId.current;
    setAuthState({ status: "checking" });
    try {
      const user = await getCurrentUser();
      if (requestId === sessionRequestId.current) {
        setAuthState(
          user ? { status: "authenticated", user } : { status: "anonymous" },
        );
      }
    } catch (error) {
      if (requestId === sessionRequestId.current) {
        setAuthState({ status: "error", message: errorMessage(error) });
      }
    }
  }, []);

  useEffect(() => {
    void refreshSession();
    return () => {
      sessionRequestId.current += 1;
    };
  }, [refreshSession]);

  useEffect(() => {
    if (
      authState.status === "anonymous" &&
      requiresAuthentication(route)
    ) {
      navigate("/login", { replace: true });
    } else if (
      authState.status === "authenticated" &&
      (route.name === "login" || route.name === "register")
    ) {
      navigate("/dashboard", { replace: true });
    }
  }, [authState.status, navigate, route.name]);

  async function handleLogin(username: string, password: string) {
    const user = await loginUser(username, password);
    sessionRequestId.current += 1;
    setLogoutError(null);
    setAuthState({ status: "authenticated", user });
    navigate("/dashboard", { replace: true });
  }

  async function handleRegister(username: string, password: string) {
    await registerUser(username, password);
  }

  async function handleLogout() {
    try {
      await logoutUser();
      sessionRequestId.current += 1;
      setLogoutError(null);
      setAuthState({ status: "anonymous" });
      navigate("/login", { replace: true });
    } catch (error) {
      setLogoutError(errorMessage(error));
    }
  }

  const user =
    authState.status === "authenticated" ? authState.user : null;
  const analysisSessionStatus =
    authState.status === "authenticated"
      ? "authenticated"
      : authState.status === "anonymous"
        ? "anonymous"
        : "unknown";
  const protectedRoute = requiresAuthentication(route);
  const authRoute =
    route.name === "login" || route.name === "register";
  let page: ReactNode;

  if (route.name === "analyze") {
    page = (
      <AnalyzePage
        navigate={navigate}
        sessionStatus={analysisSessionStatus}
      />
    );
  } else if (route.name === "not-found") {
    page = <NotFoundPage pathname={route.pathname} navigate={navigate} />;
  } else if (authRoute) {
    page =
      authState.status === "authenticated" ? (
        <PageContainer className="state-page" id="main-content">
          <LoadingState label="Opening your workspace…" />
        </PageContainer>
      ) : (
        <AuthPage
          mode={route.name}
          navigate={navigate}
          onLogin={handleLogin}
          onRegister={handleRegister}
        />
      );
  } else if (protectedRoute && authState.status === "checking") {
    page = (
      <PageContainer className="state-page" id="main-content">
        <LoadingState label="Checking your PHISHPRINT session…" />
      </PageContainer>
    );
  } else if (protectedRoute && authState.status === "error") {
    page = (
      <PageContainer className="state-page" id="main-content">
        <ErrorState
          title="Session could not be verified"
          message={authState.message}
          onRetry={() => void refreshSession()}
        />
      </PageContainer>
    );
  } else if (protectedRoute && authState.status === "anonymous") {
    page = (
      <PageContainer className="state-page" id="main-content">
        <LoadingState label="Opening secure sign in…" />
      </PageContainer>
    );
  } else if (user) {
    page = (
      <WorkspacePage
        route={route}
        user={user}
        navigate={navigate}
        onLogout={() => void handleLogout()}
      />
    );
  } else {
    page = (
      <PageContainer className="state-page" id="main-content">
        <LoadingState label="Loading PHISHPRINT…" />
      </PageContainer>
    );
  }

  return (
    <AppLayout
      route={route}
      sessionStatus={authState.status}
      user={user}
      navigate={navigate}
      onLogout={() => void handleLogout()}
    >
      {logoutError && (
        <div className="page-container state-page">
          <ErrorState title="Sign out could not be completed" message={logoutError} />
        </div>
      )}
      {authState.status === "error" && !protectedRoute && (
        <div className="page-container state-page">
          <ErrorState
            title="Session status unavailable"
            message={`${authState.message} Public URL analysis remains available.`}
            onRetry={() => void refreshSession()}
          />
        </div>
      )}
      {page}
    </AppLayout>
  );
}

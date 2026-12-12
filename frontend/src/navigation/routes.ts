export type AppRoute =
  | { name: "login" }
  | { name: "register" }
  | { name: "dashboard" }
  | { name: "analyze" }
  | { name: "history" }
  | { name: "history-detail"; analysisId: string }
  | { name: "account" }
  | { name: "not-found"; pathname: string };

export function resolveRoute(pathname: string): AppRoute {
  const normalizedPath =
    pathname.length > 1 ? pathname.replace(/\/+$/u, "") : pathname;
  switch (normalizedPath) {
    case "/":
    case "/analyze":
      return { name: "analyze" };
    case "/login":
      return { name: "login" };
    case "/register":
      return { name: "register" };
    case "/dashboard":
      return { name: "dashboard" };
    case "/history":
      return { name: "history" };
    case "/account":
      return { name: "account" };
    default: {
      const historyMatch = /^\/history\/([^/]+)$/u.exec(normalizedPath);
      if (historyMatch) {
        try {
          const analysisId = decodeURIComponent(historyMatch[1]);
          if (analysisId && !analysisId.includes("/")) {
            return { name: "history-detail", analysisId };
          }
        } catch {
          return { name: "not-found", pathname };
        }
      }
      return { name: "not-found", pathname };
    }
  }
}

export function requiresAuthentication(route: AppRoute): boolean {
  return (
    route.name === "dashboard" ||
    route.name === "history" ||
    route.name === "history-detail" ||
    route.name === "account"
  );
}

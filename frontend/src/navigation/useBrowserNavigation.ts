import { useCallback, useEffect, useState } from "react";

interface NavigationOptions {
  replace?: boolean;
}

export function useBrowserNavigation() {
  const [pathname, setPathname] = useState(() => window.location.pathname);

  useEffect(() => {
    function syncPathname() {
      setPathname(window.location.pathname);
    }
    window.addEventListener("popstate", syncPathname);
    return () => window.removeEventListener("popstate", syncPathname);
  }, []);

  const navigate = useCallback(
    (to: string, options: NavigationOptions = {}) => {
      const destination = new URL(to, window.location.origin);
      if (
        !to.startsWith("/") ||
        to.startsWith("//") ||
        destination.origin !== window.location.origin
      ) {
        throw new Error("Navigation destinations must be same-origin paths.");
      }

      const nextLocation = `${destination.pathname}${destination.search}${destination.hash}`;
      const currentLocation = `${window.location.pathname}${window.location.search}${window.location.hash}`;
      if (nextLocation === currentLocation) return;

      if (options.replace) {
        window.history.replaceState(null, "", nextLocation);
      } else {
        window.history.pushState(null, "", nextLocation);
      }
      setPathname(destination.pathname);
    },
    [],
  );

  return { pathname, navigate };
}

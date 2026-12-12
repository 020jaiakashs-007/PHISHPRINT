import type { MouseEvent, ReactNode } from "react";

interface AppLinkProps {
  to: string;
  navigate: (to: string) => void;
  children: ReactNode;
  className?: string;
  current?: boolean;
  ariaLabel?: string;
}

export function AppLink({
  to,
  navigate,
  children,
  className,
  current = false,
  ariaLabel,
}: AppLinkProps) {
  function handleClick(event: MouseEvent<HTMLAnchorElement>) {
    if (
      event.defaultPrevented ||
      event.button !== 0 ||
      event.metaKey ||
      event.ctrlKey ||
      event.shiftKey ||
      event.altKey
    ) {
      return;
    }
    event.preventDefault();
    navigate(to);
  }

  return (
    <a
      aria-current={current ? "page" : undefined}
      aria-label={ariaLabel}
      className={className}
      href={to}
      onClick={handleClick}
    >
      {children}
    </a>
  );
}

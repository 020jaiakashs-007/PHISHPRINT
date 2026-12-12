import {
  useId,
  type ButtonHTMLAttributes,
  type InputHTMLAttributes,
  type ReactNode,
} from "react";

type ButtonVariant = "primary" | "secondary" | "quiet";

interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
}

const buttonVariants: Record<ButtonVariant, string> = {
  primary: "ui-button ui-button--primary",
  secondary: "ui-button ui-button--secondary",
  quiet: "ui-button ui-button--quiet",
};

export function Button({
  variant = "primary",
  className = "",
  ...props
}: ButtonProps) {
  return (
    <button
      className={`${buttonVariants[variant]} ${className}`.trim()}
      {...props}
    />
  );
}

interface TextFieldProps extends InputHTMLAttributes<HTMLInputElement> {
  label: string;
  hint?: string;
  error?: string | null;
}

export function TextField({
  id,
  label,
  hint,
  error,
  className = "",
  ...props
}: TextFieldProps) {
  const generatedId = useId();
  const inputId = id ?? generatedId;
  const hintId = hint ? `${inputId}-hint` : undefined;
  const errorId = error ? `${inputId}-error` : undefined;
  const describedBy = [props["aria-describedby"], hintId, errorId]
    .filter(Boolean)
    .join(" ") || undefined;

  return (
    <div className="ui-field-group">
      <label className="ui-label" htmlFor={inputId}>
        {label}
      </label>
      <input
        id={inputId}
        className={`ui-field ${className}`.trim()}
        {...props}
        aria-describedby={describedBy}
        aria-invalid={error ? true : props["aria-invalid"]}
      />
      {hint && (
        <p className="ui-hint" id={hintId}>
          {hint}
        </p>
      )}
      {error && (
        <p className="ui-error" id={errorId} role="alert">
          {error}
        </p>
      )}
    </div>
  );
}

interface PageContainerProps {
  children: ReactNode;
  className?: string;
  id?: string;
  as?: "main" | "div";
}

export function PageContainer({
  children,
  className = "",
  id,
  as: Container = "main",
}: PageContainerProps) {
  return (
    <Container className={`page-container ${className}`.trim()} id={id}>
      {children}
    </Container>
  );
}

export function LoadingState({ label }: { label: string }) {
  return (
    <div className="ui-state ui-state--loading" role="status" aria-live="polite">
      <span className="ui-spinner" aria-hidden="true" />
      <span>{label}</span>
    </div>
  );
}

export function ErrorState({
  title,
  message,
  onRetry,
}: {
  title: string;
  message: string;
  onRetry?: () => void;
}) {
  return (
    <section className="ui-state ui-state--error" role="alert">
      <h2 className="font-display text-lg font-semibold">{title}</h2>
      <p className="mt-2 text-sm leading-6 text-muted">{message}</p>
      {onRetry && (
        <Button className="mt-4" onClick={onRetry} variant="secondary">
          Try again
        </Button>
      )}
    </section>
  );
}

export function EmptyState({
  title,
  message,
  action,
}: {
  title: string;
  message: string;
  action?: ReactNode;
}) {
  return (
    <section className="ui-state ui-state--empty">
      <h2 className="font-display text-lg font-semibold text-primary">
        {title}
      </h2>
      <p className="mt-2 text-sm leading-6 text-muted">{message}</p>
      {action && <div className="mt-5">{action}</div>}
    </section>
  );
}

export function PageHeading({
  id,
  eyebrow,
  title,
  description,
}: {
  id?: string;
  eyebrow: string;
  title: string;
  description: string;
}) {
  return (
    <div className="mb-8">
      <p className="mb-3 text-xs font-semibold uppercase tracking-[0.18em] text-accent-text">
        {eyebrow}
      </p>
      <h1
        className="font-display text-3xl font-semibold leading-tight tracking-tight text-primary sm:text-4xl"
        id={id}
      >
        {title}
      </h1>
      <p className="mt-3 max-w-2xl text-sm leading-6 text-muted sm:text-base">
        {description}
      </p>
    </div>
  );
}

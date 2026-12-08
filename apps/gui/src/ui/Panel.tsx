import type { ReactNode } from "react";

/** Solid content panel: title, scrolling body, footer with summary and buttons. */
export function Panel({
  title,
  subtitle,
  footer,
  children,
  className = "",
}: {
  title?: ReactNode;
  subtitle?: ReactNode;
  footer?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={`panel ${className}`} aria-labelledby={title ? "panel-title" : undefined}>
      {title && (
        <div className="panel__header">
          <h1 id="panel-title" className="panel__title" tabIndex={-1}>
            {title}
          </h1>
          {subtitle && <p className="panel__subtitle">{subtitle}</p>}
        </div>
      )}
      <div className="panel__body">{children}</div>
      {footer && <footer className="panel__footer">{footer}</footer>}
    </section>
  );
}

import { useEffect, useLayoutEffect, useRef, useState, type ReactNode } from "react";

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
  const body = useRef<HTMLDivElement>(null);
  const [scrolls, setScrolls] = useState(false);
  // A body that overflows can be scrolled from the keyboard only if it takes focus (WCAG 2.1.1; axe
  // scrollable-region-focusable): it becomes a named tab stop then, and only then.
  const measure = () => {
    const el = body.current;
    if (el) setScrolls(el.scrollHeight > el.clientHeight + 1);
  };
  useLayoutEffect(measure);
  useEffect(() => {
    const ro = new ResizeObserver(measure);
    if (body.current) ro.observe(body.current);
    return () => ro.disconnect();
  }, []);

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
      <div
        ref={body}
        className="panel__body"
        {...(scrolls && { tabIndex: 0, role: "group", "aria-labelledby": title ? "panel-title" : undefined })}
      >
        {children}
      </div>
      {footer && <footer className="panel__footer">{footer}</footer>}
    </section>
  );
}

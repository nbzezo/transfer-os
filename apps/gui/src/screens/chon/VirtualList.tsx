import { useLayoutEffect, useRef, useState, type ReactNode } from "react";

/** Row height in px; `.vlist .row` in style.css uses the same number. */
const ROW = 56;
const OVERSCAN = 8;

/**
 * Scrolling list with fixed-height rows: only the rows in view are in the DOM, so a scan with
 * hundreds of thousands of files stays fast.
 */
// shortcut: Tab reaches only the rendered rows (view + overscan); add arrow-key row navigation if P3-7 needs it.
export function VirtualList<T>({
  rows,
  rowKey,
  label,
  children,
}: {
  rows: T[];
  rowKey: (row: T) => string | number;
  label: string;
  children: (row: T) => ReactNode;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const [view, setView] = useState({ top: 0, height: 0 });
  const measure = () => setView({ top: ref.current!.scrollTop, height: ref.current!.clientHeight });

  useLayoutEffect(() => {
    const observer = new ResizeObserver(measure);
    observer.observe(ref.current!);
    return () => observer.disconnect();
  }, []);

  const first = Math.max(0, Math.floor(view.top / ROW) - OVERSCAN);
  const last = Math.min(rows.length, Math.ceil((view.top + view.height) / ROW) + OVERSCAN);

  return (
    <div ref={ref} className="vlist" onScroll={measure}>
      <ul className="list" aria-label={label} style={{ height: rows.length * ROW }}>
        {rows.slice(first, last).map((row, k) => (
          <li
            key={rowKey(row)}
            className="row"
            style={{ top: (first + k) * ROW }}
            aria-setsize={rows.length}
            aria-posinset={first + k + 1}
          >
            {children(row)}
          </li>
        ))}
      </ul>
    </div>
  );
}

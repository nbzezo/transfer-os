import { useState } from "react";
import { CircleCheck, CircleX, Info, TriangleAlert } from "lucide-react";
import { formatBytes, t, type Key } from "../../i18n";
import { go, step } from "../../nav";
import { Panel } from "../../ui/Panel";
import mock from "./mock.json";
import "./style.css";

type Severity = "error" | "warning" | "info" | "ok";
const ICON = { error: CircleX, warning: TriangleAlert, info: Info, ok: CircleCheck };

// Params holding byte counts; every other param is shown as is.
const BYTE_PARAMS = new Set(["need", "selected", "free"]);
const withBytes = (params: Record<string, string | number | undefined>) =>
  Object.fromEntries(
    Object.entries(params).map(([k, v]) => [k, BYTE_PARAMS.has(k) && typeof v === "number" ? formatBytes(v) : v]),
  );

export function Preflight() {
  const [resolved, setResolved] = useState<string[]>([]);
  const items = mock.items.map((i) => ({
    ...i,
    params: withBytes(i.params),
    severity: (resolved.includes(i.code) ? "ok" : i.severity) as Severity,
  }));
  const n = (s: Severity) => items.filter((i) => i.severity === s).length;
  const blocked = n("error") > 0;

  return (
    <Panel
      title={t("preflight.title")}
      subtitle={t("preflight.subtitle")}
      footer={
        <>
          <p className="panel__footer-info" aria-live="polite">
            <span>{t("preflight.summary", { errors: n("error"), warnings: n("warning"), infos: n("info") })}</span>
            {blocked && <strong className="preflight__blocked">{t("preflight.blocked")}</strong>}
          </p>
          <button className="btn" onClick={() => step("kiem-tra", -1)}>
            {t("common.back")}
          </button>
          <button className="btn btn--primary" disabled={blocked} onClick={() => go("dang-chuyen")}>
            {t("preflight.start")}
          </button>
        </>
      }
    >
      <ul className="preflight">
        {items.map((i) => {
          const Icon = ICON[i.severity];
          const base = `preflight.item.${i.code}`;
          return (
            <li key={i.code} className="preflight__item" data-severity={i.severity}>
              <Icon size={22} strokeWidth={1.75} className="preflight__icon" aria-hidden="true" />
              <div className="row__main">
                <p className="row__title">{t(`${base}.title` as Key, i.params)}</p>
                <p className="muted preflight__detail">{t(`${base}.detail` as Key, i.params)}</p>
              </div>
              {resolved.includes(i.code) ? (
                <span className="faint">{t("preflight.resolved")}</span>
              ) : (
                i.action && (
                  // Mockup: fixing the error unblocks the start button; other actions open guides later.
                  <button
                    className="btn"
                    onClick={() => i.severity === "error" && setResolved((r) => [...r, i.code])}
                  >
                    {t(`${base}.action` as Key)}
                  </button>
                )
              )}
            </li>
          );
        })}
      </ul>
    </Panel>
  );
}

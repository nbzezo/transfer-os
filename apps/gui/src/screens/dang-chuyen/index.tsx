import { useState } from "react";
import { Pause, Play, TriangleAlert } from "lucide-react";
import { formatBytes, formatNumber, formatSpeed, t } from "../../i18n";
import { call, IpcFailure, useIpcEvent, type Call, type Progress } from "../../ipc";
import { go } from "../../nav";
import { Panel } from "../../ui/Panel";
import "./style.css";

/** Where the Done screen finds the finished transfer's package id (survives a reload). */
export const PACKAGE_KEY = "tos.package_id";

export function Transfer() {
  const [p, setP] = useState<Progress>();
  const [paused, setPaused] = useState(false);
  const [warnings, setWarnings] = useState<string[]>([]);
  const [error, setError] = useState<string>();

  useIpcEvent((e) => {
    if (e.event === "progress") setP(e.data);
    else if (e.event === "warning") setWarnings((w) => [...w, e.data.message]);
    else if (e.event === "finished") {
      sessionStorage.setItem(PACKAGE_KEY, e.data.package_id);
      go("hoan-tat");
    }
  });

  async function send(c: Call) {
    setError(undefined);
    try {
      await call(c);
      return true;
    } catch (e) {
      setError(e instanceof IpcFailure ? e.message : String(e));
      return false;
    }
  }

  const total = p?.total_bytes || p?.total_items || 0;
  const done = p?.total_bytes ? p.done_bytes : (p?.done_items ?? 0);
  const percent = total ? Math.floor((done / total) * 100) : 0;
  const speed = !paused && p?.bytes_per_sec ? p.bytes_per_sec : 0;
  const minutesLeft = p && speed ? Math.ceil((p.total_bytes - p.done_bytes) / speed / 60) : 0;

  return (
    <Panel
      title={paused ? t("transfer.paused") : t("transfer.title")}
      subtitle={t("transfer.subtitle")}
      footer={
        <>
          <p className="panel__footer-info">
            {error && (
              <strong className="transfer__error" role="alert">
                {error}
              </strong>
            )}
          </p>
          <button
            className="btn btn--danger"
            onClick={async () => (await send({ method: "cancel" })) && go("kiem-tra")}
          >
            {t("transfer.stop")}
          </button>
          <button
            className="btn"
            onClick={async () => (await send({ method: paused ? "resume" : "pause" })) && setPaused(!paused)}
          >
            {paused ? <Play size={16} aria-hidden="true" /> : <Pause size={16} aria-hidden="true" />}
            {paused ? t("transfer.resume") : t("transfer.pause")}
          </button>
        </>
      }
    >
      <div className="transfer" data-paused={paused}>
        <p className="transfer__phase muted">{p ? t(`transfer.phase.${p.phase}`) : t("transfer.waiting")}</p>
        <p className="transfer__percent" aria-hidden="true">
          {percent}%
        </p>
        <div
          className="progress transfer__bar"
          role="progressbar"
          aria-valuenow={percent}
          aria-valuemin={0}
          aria-valuemax={100}
          aria-label={t("transfer.title")}
        >
          <div className="progress__bar" style={{ width: `${percent}%` }} />
        </div>

        <dl className="transfer__stats">
          <div>
            <dt>{t("transfer.moved")}</dt>
            <dd>
              {formatBytes(p?.done_bytes ?? 0)} / {formatBytes(p?.total_bytes ?? 0)}
            </dd>
          </div>
          <div>
            <dt>{t("transfer.speed")}</dt>
            <dd>{speed ? formatSpeed(speed) : "—"}</dd>
          </div>
          <div>
            <dt>{t("transfer.remaining")}</dt>
            <dd>{minutesLeft ? t("select.minutes", { n: minutesLeft }) : "—"}</dd>
          </div>
          <div>
            <dt>{t("transfer.files")}</dt>
            <dd>
              {formatNumber(p?.done_items ?? 0)} / {formatNumber(p?.total_items ?? 0)}
            </dd>
          </div>
        </dl>

        {p?.current && (
          <p className="transfer__now">
            <span className="faint">{t("transfer.now")}</span>{" "}
            <span className="mono" title={p.current}>
              {p.current}
            </span>
          </p>
        )}

        {warnings.length > 0 && (
          <section className="transfer__warnings" aria-labelledby="warnings-title">
            <h2 id="warnings-title" className="card__title">
              {t("transfer.warnings", { n: warnings.length })}
            </h2>
            <ul className="list" aria-live="polite">
              {warnings.map((w, i) => (
                <li key={i} className="row">
                  <TriangleAlert size={18} className="transfer__warn" aria-hidden="true" />
                  <span className="row__main">{w}</span>
                </li>
              ))}
            </ul>
          </section>
        )}
      </div>
    </Panel>
  );
}

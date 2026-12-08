import { useState } from "react";
import { ChevronDown, Circle, CircleCheck, LoaderCircle, Pause, Play } from "lucide-react";
import { formatBytes, formatNumber, formatSpeed, t, type Key } from "../../i18n";
import { go } from "../../nav";
import { Panel } from "../../ui/Panel";
import mock from "./mock.json";
import "./style.css";

type State = "done" | "running" | "pending";
type Item = (typeof mock.items)[number] & { known?: string; name?: string; n?: number };

function label(i: Item) {
  if (i.kind === "user") return t("transfer.kind.user", { name: i.name ?? "" });
  if (i.kind === "apps" || i.kind === "settings") return t(`transfer.kind.${i.kind}`, { n: i.n ?? 0 });
  return i.known ? t(`select.folder.${i.known}` as Key) : (i.name ?? "");
}

export function Transfer() {
  const [paused, setPaused] = useState(false);
  const percent = Math.round((mock.doneBytes / mock.totalBytes) * 100);

  return (
    <Panel
      title={paused ? t("transfer.paused") : t("transfer.title")}
      subtitle={t("transfer.subtitle")}
      footer={
        <>
          <span className="panel__footer-info" />
          <button className="btn btn--danger" onClick={() => go("kiem-tra")}>
            {t("transfer.stop")}
          </button>
          <button className="btn" onClick={() => setPaused((p) => !p)}>
            {paused ? <Play size={16} aria-hidden="true" /> : <Pause size={16} aria-hidden="true" />}
            {paused ? t("transfer.resume") : t("transfer.pause")}
          </button>
          {/* Mockup only: the real screen moves on by itself at 100%. */}
          <button className="btn btn--primary" onClick={() => go("hoan-tat")}>
            {t("common.continue")}
          </button>
        </>
      }
    >
      <div className="transfer" data-paused={paused}>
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
              {formatBytes(mock.doneBytes)} / {formatBytes(mock.totalBytes)}
            </dd>
          </div>
          <div>
            <dt>{t("transfer.speed")}</dt>
            <dd>{paused ? "—" : formatSpeed(mock.bytesPerSec)}</dd>
          </div>
          <div>
            <dt>{t("transfer.remaining")}</dt>
            <dd>{paused ? "—" : t("select.minutes", { n: mock.remainingMinutes })}</dd>
          </div>
          <div>
            <dt>{t("transfer.files")}</dt>
            <dd>
              {formatNumber(mock.doneFiles)} / {formatNumber(mock.totalFiles)}
            </dd>
          </div>
        </dl>

        <p className="transfer__now">
          <span className="faint">{t("transfer.now")}</span>{" "}
          <span className="mono" title={mock.current}>
            {mock.current}
          </span>
        </p>

        <details className="transfer__details" open>
          <summary>
            <ChevronDown size={16} className="transfer__chevron" aria-hidden="true" />
            {t("transfer.items", { n: mock.items.length })}
          </summary>
          <ul className="list">
            {mock.items.map((i) => {
              const state = i.state as State;
              return (
                <li key={i.id} className="row">
                  {state === "done" && <CircleCheck size={18} className="transfer__ok" aria-hidden="true" />}
                  {state === "running" && (
                    <LoaderCircle size={18} className={paused ? "" : "spin"} aria-hidden="true" />
                  )}
                  {state === "pending" && <Circle size={18} className="faint" aria-hidden="true" />}
                  <span className="row__main row__title">{label(i)}</span>
                  {state === "running" && (
                    <div className="progress transfer__mini" aria-hidden="true">
                      <div className="progress__bar" style={{ width: `${i.percent}%` }} />
                    </div>
                  )}
                  <span className="row__meta">
                    {state === "running" ? `${i.percent}%` : t(`transfer.state.${state}`)}
                  </span>
                </li>
              );
            })}
          </ul>
        </details>
      </div>
    </Panel>
  );
}

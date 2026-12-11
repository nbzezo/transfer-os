import { useEffect, useState } from "react";
import { CircleCheck, CircleMinus, LoaderCircle, Pause, Play, TriangleAlert, type LucideIcon } from "lucide-react";
import { formatBytes, formatNumber, formatSpeed, t, type Key } from "../../i18n";
import { call, IpcFailure, useIpcEvent, type Call, type Manifest, type Progress } from "../../ipc";
import { go } from "../../nav";
import { Panel } from "../../ui/Panel";
import { machineLink } from "../chao-mung/role";
import { onPackage, packageManifest, packageReady } from "../dang-nhan/package";
import { forgetScan } from "../quet/scan";
import { setUiState } from "../../uiState.ts";
import { appRows, appStateText, withAppState, type AppStates, type Tone } from "./apps";
import "./style.css";

/**
 * What the progress is for (ADR 0011 mục 3). `send`: the old machine packs and sends (or writes to the drive)
 * until `package_sent`. `receive`: the new machine waits for the package until `package_ready`. `apply`: the new
 * machine puts the package in place until `finished`.
 */
type Mode = "send" | "receive" | "apply";

const TONE_ICON: Record<Tone, LucideIcon> = {
  busy: LoaderCircle,
  ok: CircleCheck,
  warn: TriangleAlert,
  none: CircleMinus,
};

export const Send = () => <Transfer mode="send" />;
export const Receive = () => <Transfer mode="receive" />;
export const Apply = () => <Transfer mode="apply" />;

function Transfer({ mode }: { mode: Mode }) {
  const [p, setP] = useState<Progress>();
  const [paused, setPaused] = useState(false);
  const [sent, setSent] = useState(false);
  const [warnings, setWarnings] = useState<string[]>([]);
  const [error, setError] = useState<string>();
  const [opened, setOpened] = useState<Manifest>();
  const [apps, setApps] = useState<AppStates>(new Map());
  const [link] = useState(machineLink);

  useEffect(() => {
    if (mode === "receive") {
      // The package may have come before this screen (drive import, or a quick send). A pre-sync package waits on
      // Chọn, from its manifest, so the waiting screen also survives a reload (ADR 0016 mục 5).
      if (packageReady()) go("chon");
      return onPackage(() => go("chon"));
    }
    if (mode === "apply") {
      // Also after a reload: the page asks the agent for the open package again (ADR 0011 mục 2).
      let live = true;
      packageManifest().then(
        (m) => live && setOpened(m),
        () => {}, // only the caption and app names; the transfer itself does not need them
      );
      return () => {
        live = false;
      };
    }
  }, [mode]);

  useIpcEvent((e) => {
    if (e.event === "progress") setP(e.data);
    else if (e.event === "warning") setWarnings((w) => [...w, e.data.message]);
    else if (e.event === "app" && mode === "apply") setApps((s) => withAppState(s, e.data.app, e.data.state));
    else if (e.event === "package_sent" && mode === "send") {
      forgetScan(); // choosing again means a new scan and a new package (ADR 0011 mục 1)
      setSent(true);
    } else if (e.event === "finished" && mode === "apply") {
      setUiState({ finished_package: e.data.package_id }); // for Hoàn tất, also after a reload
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

  // Sending and receiving count source bytes on both machines; a package with no data has no percentage.
  const total = mode === "apply" ? p?.total_bytes || p?.total_items || 0 : (p?.total_bytes ?? 0);
  const done = p?.total_bytes ? p.done_bytes : (p?.done_items ?? 0);
  const percent = sent ? 100 : total ? Math.min(100, Math.floor((done / total) * 100)) : null;
  const speed = !paused && p?.bytes_per_sec ? p.bytes_per_sec : 0;
  const minutesLeft = p && speed ? Math.ceil((p.total_bytes - p.done_bytes) / speed / 60) : 0;
  const rows = appRows(opened, apps);
  const key = mode === "send" ? `send.${link}` : mode === "receive" ? `receive.${link}` : "transfer";
  const title = sent ? t(`${key}.done` as Key) : paused ? t("transfer.paused") : t(`${key}.title` as Key);

  const footer =
    mode === "receive" ? (
      <p className="panel__footer-info" />
    ) : sent ? (
      <>
        <p className="panel__footer-info" />
        <button className="btn btn--primary" onClick={() => go("chao-mung")}>
          {t("common.done")}
        </button>
      </>
    ) : (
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
          onClick={async () => (await send({ method: "cancel" })) && go(mode === "send" ? "chon" : "kiem-tra")}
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
    );

  return (
    <Panel title={title} subtitle={sent ? undefined : t(`${key}.subtitle` as Key)} footer={footer}>
      {sent ? (
        <div className="transfer transfer--sent" role="status">
          <CircleCheck size={40} strokeWidth={1.5} className="transfer__done-icon" aria-hidden="true" />
          <p className="transfer__next">{t(`send.${link}.next` as Key)}</p>
        </div>
      ) : (
        <div className="transfer" data-paused={paused}>
          {opened && <p className="faint transfer__from">{t("transfer.from", { name: opened.source.hostname })}</p>}
          <p className="transfer__phase muted">
            {p
              ? t(`transfer.phase.${p.phase}`)
              : t(mode === "receive" ? `receive.${link}.waiting` : "transfer.waiting")}
          </p>
          <p className="transfer__percent" aria-hidden="true">
            {percent === null ? "—" : `${percent}%`}
          </p>
          <div
            className="progress transfer__bar"
            role="progressbar"
            aria-valuenow={percent ?? undefined}
            aria-valuemin={0}
            aria-valuemax={100}
            aria-label={title}
          >
            <div className="progress__bar" style={{ width: `${percent ?? 0}%` }} />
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

          {rows.length > 0 && (
            <section className="transfer__apps" aria-labelledby="apps-title">
              <h2 id="apps-title" className="card__title">
                {t("transfer.apps")}
              </h2>
              <ul className="list">
                {rows.map(({ app, state }) => {
                  const s = appStateText(state);
                  const Icon = TONE_ICON[s.tone];
                  return (
                    <li key={app.id} className="row" data-app={app.id}>
                      <span className="tile" aria-hidden="true">
                        {app.name.charAt(0)}
                      </span>
                      <span className="row__main row__title">{app.name}</span>
                      <span className={`transfer__app-state transfer__app-state--${s.tone}`}>
                        <Icon
                          size={16}
                          className={s.tone === "busy" && !paused ? "spin" : undefined}
                          aria-hidden="true"
                        />
                        {t(s.key as Key, s.vars)}
                      </span>
                    </li>
                  );
                })}
              </ul>
            </section>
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
      )}
    </Panel>
  );
}

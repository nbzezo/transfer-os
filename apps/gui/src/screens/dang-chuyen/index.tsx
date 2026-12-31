import { useEffect, useRef, useState, useSyncExternalStore } from "react";
import { CircleCheck, CircleMinus, LoaderCircle, Pause, Play, TriangleAlert, type LucideIcon } from "lucide-react";
import { formatBytes, formatNumber, formatSpeed, t, type Key } from "../../i18n";
import { call, IpcFailure, useIpcEvent, type Call, type Manifest, type Progress } from "../../ipc";
import { go } from "../../nav";
import { Panel } from "../../ui/Panel";
import { machineLink } from "../chao-mung/role";
import { LockedPanel, ReceivedPackages } from "../dang-nhan/Locked";
import { lockedPackage, onLocked, onPackage, packageManifest, packageReady } from "../dang-nhan/package";
import { isInterruption, RECONNECT_GRACE_MS } from "../dang-nhan/received";
import { forgetScan } from "../quet/scan";
import { setUiState } from "../../uiState.ts";
import { applyWarnings, appStates, onAppStore } from "./app-store";
import { appRows, appStateText, type Tone } from "./apps";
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
export const Apply = () => <Transfer mode="apply" />;

/** Interruption warnings held back on the new machine, and the timer that shows them. */
type Held = { messages: string[]; timer?: ReturnType<typeof setTimeout> };

/** Đang nhận: the package on its way, or an encrypted one that came and waits for "Mở gói" (ADR 0015 mục 7). */
export function Receive() {
  const locked = useSyncExternalStore(onLocked, lockedPackage);
  const [link] = useState(machineLink);
  return link === "network" && locked ? <LockedPanel id={locked} /> : <Transfer mode="receive" />;
}

function Transfer({ mode }: { mode: Mode }) {
  const [p, setP] = useState<Progress>();
  const [paused, setPaused] = useState(false);
  const [sent, setSent] = useState(false);
  /** Sending and receiving; the new machine's `apply` keeps them in app-store.ts, from before this screen. */
  const [ownWarnings, setWarnings] = useState<string[]>([]);
  const [error, setError] = useState<string>();
  /** Old machine, network: sending stopped for good (`SendFailed`, then `unpaired`); the agent's words. */
  const [stopped, setStopped] = useState<string>();
  const [opened, setOpened] = useState<Manifest>();
  /**
   * New machine, network: "Kết nối với máy cũ bị gián đoạn…" held back while the old machine may come back (it drops
   * the connection on purpose to run Argon2, ADR 0016 mục 6); shown only if nothing comes within
   * `RECONNECT_GRACE_MS` of the latest interruption. Not cleared on unmount: the timer is.
   */
  const held = useRef<Held | null>(null);
  const lastWarning = useRef<string>(undefined);
  const apps = useSyncExternalStore(onAppStore, appStates);
  const kept = useSyncExternalStore(onAppStore, applyWarnings);
  const warnings = mode === "apply" ? kept : ownWarnings;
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

  useEffect(() => () => clearTimeout(held.current?.timer), []);

  /** The old machine is back (progress, or the package): the held-back interruption is dropped. */
  function reconnected() {
    if (!held.current) return;
    clearTimeout(held.current.timer);
    held.current = null;
  }

  useIpcEvent((e) => {
    if (mode === "receive" && link === "network") {
      if (e.event === "warning" && isInterruption(e.data.message)) {
        // Each new interruption starts the grace again: a hand-over drops the connection twice (Argon2 for the new
        // key, then for the base package after fetch), maybe with no progress in between. Held sentences add up.
        const h: Held = held.current ?? { messages: [] };
        clearTimeout(h.timer);
        h.messages.push(e.data.message);
        h.timer = setTimeout(() => {
          if (held.current !== h) return;
          held.current = null;
          setWarnings((w) => [...w, ...h.messages]);
        }, RECONNECT_GRACE_MS);
        held.current = h;
        return;
      }
      if (e.event === "progress" || e.event === "package_locked" || e.event === "package_ready") reconnected();
    }
    // `SendFailed` is the agent's warning (why) and `unpaired` right after it.
    const justBefore = lastWarning.current;
    lastWarning.current = e.event === "warning" ? e.data.message : undefined;
    if (e.event === "progress") setP(e.data);
    else if (e.event === "warning") setWarnings((w) => [...w, e.data.message]);
    else if (e.event === "unpaired" && mode === "send" && link === "network" && !sent) {
      // The new machine refused or cancelled, or the old one gave up reconnecting: the agent's words as they are.
      setStopped(justBefore ?? t(`connect.unpaired.${e.data.reason}`));
    } else if (e.event === "package_sent" && mode === "send") {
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
  const rows = mode === "apply" ? appRows(opened, apps) : [];
  const key = mode === "send" ? `send.${link}` : mode === "receive" ? `receive.${link}` : "transfer";
  const title = stopped
    ? t("send.network.failed")
    : sent
      ? t(`${key}.done` as Key)
      : paused
        ? t("transfer.paused")
        : t(`${key}.title` as Key);

  const footer =
    mode === "receive" ? (
      <p className="panel__footer-info" />
    ) : stopped ? (
      <>
        <p className="panel__footer-info" />
        <button className="btn btn--primary" onClick={() => go("ket-noi")}>
          {t("send.network.repair")}
        </button>
      </>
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
    <Panel title={title} subtitle={sent || stopped ? undefined : t(`${key}.subtitle` as Key)} footer={footer}>
      {stopped ? (
        <div className="transfer transfer--sent">
          <TriangleAlert size={40} strokeWidth={1.5} className="transfer__warn" aria-hidden="true" />
          <p className="transfer__error" role="alert">
            {stopped}
          </p>
          <p className="transfer__next">{t("send.network.failedNext")}</p>
        </div>
      ) : sent ? (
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

          {mode === "receive" && link === "network" && !p && <ReceivedPackages />}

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

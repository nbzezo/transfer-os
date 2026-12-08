import { useEffect, useRef, useState } from "react";
import { AppWindow, CircleCheck, FolderOpen, LoaderCircle, SlidersHorizontal, Users } from "lucide-react";
import { IpcFailure, useIpcEvent, type Manifest } from "../../ipc";
import { formatBytes, formatNumber, t } from "../../i18n";
import { step } from "../../nav";
import { Panel } from "../../ui/Panel";
import { cancelScan, scan, scanned } from "./scan";
import "./style.css";

const CATS = [
  { id: "users", icon: Users },
  { id: "files", icon: FolderOpen },
  { id: "apps", icon: AppWindow },
  { id: "settings", icon: SlidersHorizontal },
] as const;
type Cat = (typeof CATS)[number]["id"];

function detail(id: Cat, m: Manifest) {
  switch (id) {
    case "users":
      return t("scan.detail.users", { n: m.users.length });
    case "files": {
      const sizes = m.items.flatMap((i) => (i.kind.type === "file" ? [i.kind.size] : []));
      const bytes = sizes.reduce((s, n) => s + n, 0);
      return t("scan.detail.files", { size: formatBytes(bytes), n: formatNumber(sizes.length) });
    }
    case "apps":
      return t("scan.detail.apps", { n: m.apps.length });
    case "settings":
      return t("scan.detail.settings", { n: m.items.filter((i) => i.kind.type === "setting").length });
  }
}

const R = 88;
const C = 2 * Math.PI * R;

export function Scan() {
  const [manifest, setManifest] = useState(scanned);
  const [error, setError] = useState<string | null>(null);
  const [attempt, setAttempt] = useState(0);
  const [progress, setProgress] = useState({ percent: 0, minutes: 0, current: "" });
  const started = useRef(0);

  useIpcEvent((e) => {
    if (e.event !== "progress" || e.data.phase !== "scanning" || !e.data.total_items) return;
    const f = Math.min(e.data.done_items / e.data.total_items, 1);
    const left = f > 0 ? ((Date.now() - started.current) * (1 - f)) / f : 0;
    setProgress((p) => ({
      percent: Math.floor(f * 100),
      minutes: Math.ceil(left / 60_000),
      current: e.data.current ?? p.current,
    }));
  });

  useEffect(() => {
    if (manifest) return;
    let live = true;
    started.current = Date.now();
    scan().then(
      (m) => live && setManifest(m),
      (e) => {
        if (!(e instanceof IpcFailure)) throw e;
        if (live) setError(e.message);
      },
    );
    return () => {
      live = false;
    };
  }, [manifest, attempt]);

  function cancel() {
    // Nothing to show if cancel fails: the user is leaving, and a stuck scan reports itself on the next try.
    if (!manifest) cancelScan().catch(() => {});
    step("quet", -1);
  }

  const percent = manifest ? 100 : progress.percent;

  return (
    <Panel
      title={t("scan.title")}
      subtitle={t("scan.subtitle")}
      footer={
        <>
          <p className="panel__footer-info">
            {error && (
              <span role="alert" className="scan__error">
                {error}
              </span>
            )}
          </p>
          <button className="btn" onClick={cancel}>
            {t("common.cancel")}
          </button>
          {error ? (
            <button
              className="btn btn--primary"
              onClick={() => {
                setError(null);
                setProgress({ percent: 0, minutes: 0, current: "" });
                setAttempt((a) => a + 1);
              }}
            >
              {t("scan.retry")}
            </button>
          ) : (
            <button className="btn btn--primary" disabled={!manifest} onClick={() => step("quet", 1)}>
              {t("common.continue")}
            </button>
          )}
        </>
      }
    >
      <div className="scan">
        <div
          className="scan__ring"
          role="progressbar"
          aria-valuenow={percent}
          aria-valuemin={0}
          aria-valuemax={100}
          aria-label={t("scan.title")}
        >
          <svg viewBox="0 0 200 200" aria-hidden="true">
            <circle className="scan__track" cx="100" cy="100" r={R} />
            <circle
              className="scan__value"
              cx="100"
              cy="100"
              r={R}
              strokeDasharray={C}
              strokeDashoffset={C * (1 - percent / 100)}
            />
          </svg>
          <div className="scan__ring-label">
            <span className="scan__percent">{percent}%</span>
            {!manifest && !error && progress.minutes > 0 && (
              <span className="muted">
                {t("scan.remaining", { time: t("select.minutes", { n: progress.minutes }) })}
              </span>
            )}
          </div>
        </div>

        <div className="scan__side">
          <ul className="list">
            {CATS.map(({ id, icon: Icon }) => (
              <li key={id} className="row" data-state={manifest ? "done" : "running"}>
                <span className="tile">
                  <Icon size={18} strokeWidth={1.75} />
                </span>
                <span className="row__main">
                  <span className="row__title">{t(`scan.cat.${id}`)}</span>
                  {manifest && <span className="row__sub">{detail(id, manifest)}</span>}
                </span>
                <span className="scan__state">
                  {manifest ? (
                    <>
                      <CircleCheck size={18} className="scan__ok" aria-hidden="true" />
                      <span className="sr-only">{t("scan.state.done")}</span>
                    </>
                  ) : (
                    !error && (
                      <>
                        <LoaderCircle size={18} className="spin" aria-hidden="true" />
                        <span className="muted">{t("scan.state.running")}</span>
                      </>
                    )
                  )}
                </span>
              </li>
            ))}
          </ul>
          {!manifest && progress.current && (
            <p className="scan__now">
              <span className="faint">{t("scan.now")}</span>
              <span className="mono scan__path" title={progress.current}>
                {progress.current}
              </span>
            </p>
          )}
        </div>
      </div>
    </Panel>
  );
}

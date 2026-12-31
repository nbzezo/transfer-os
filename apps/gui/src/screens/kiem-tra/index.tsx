import { useEffect, useState } from "react";
import { CircleCheck, CircleX, Info, RefreshCw, TriangleAlert } from "lucide-react";
import { formatBytes, t } from "../../i18n";
import { call, expect, IpcFailure, type CheckSeverity, type Preflight as Result } from "../../ipc";
import { go, step } from "../../nav";
import { PackageWarning, PACKAGE_WARNING } from "../../ui/PackageWarning";
import { Panel } from "../../ui/Panel";
import { machineLink, machineRole, requestReopen, writesPackage } from "../chao-mung/role";
import { forgetWarnings } from "../dang-chuyen/app-store";
import { forgetPackage, packageId, packageManifest, packageReady } from "../dang-nhan/package";
import { startFailure } from "./startError";
import "./style.css";

const ICON = { error: CircleX, warning: TriangleAlert, info: Info, ok: CircleCheck };
const message = (e: unknown) => (e instanceof IpcFailure ? e.message : String(e));

/** Checks from the agent (ADR 0009 mục 1), shown as the agent wrote them; any error blocks the start. */
export function Preflight() {
  const [result, setResult] = useState<Result>();
  const [checking, setChecking] = useState(true);
  const [starting, setStarting] = useState(false);
  const [error, setError] = useState<string>();
  // `start` found the package (or its pre-sync) on the drive changed since it was opened: open it again from
  // Chào mừng (a new `import_from`, the password typed again). Never retried by itself: `state.json` busy is
  // retried by hand too, with "Bắt đầu chuyển".
  const [reopen, setReopen] = useState(false);
  // ADR 0008 §5: shown when this machine stores the package on disk in the clear; never closable, never blocks
  // start. A package received encrypted (ADR 0015 mục 7) needs none; unknown (after a reload) asks the agent's list.
  const [link] = useState(machineLink);
  const [warnPackage, setWarnPackage] = useState(
    () => writesPackage(machineRole(), link) && packageReady()?.encrypted !== true,
  );
  useEffect(() => {
    const id = packageId();
    if (!warnPackage || packageReady() || !id) return;
    let live = true;
    call({ method: "list_received" }).then(
      (r) => {
        if (live && expect(r, "received").some((p) => p.package_id === id && p.encrypted)) setWarnPackage(false);
      },
      () => {}, // keep the warning when unsure
    );
    return () => {
      live = false;
    };
  }, []);

  async function check() {
    setChecking(true);
    setError(undefined);
    try {
      setResult(expect(await call({ method: "preflight" }), "preflight"));
    } catch (e) {
      setError(message(e));
    }
    setChecking(false);
  }

  useEffect(() => {
    check();
  }, []);

  const n = (s: CheckSeverity) => result?.checks.filter((c) => c.severity === s).length ?? 0;
  const blocked = !result || n("error") > 0;

  async function start() {
    setStarting(true);
    setError(undefined);
    setReopen(false);
    forgetWarnings();
    try {
      await call({ method: "start", params: null });
      go("dang-chuyen");
    } catch (e) {
      // Hand-over or not, from the announcement or (after a reload) the manifest the agent still has.
      const handover =
        packageReady()?.base != null || (await packageManifest().then((m) => m.base != null, () => false));
      const f = startFailure(e, handover, link);
      setError(f.key ? t(f.key) : message(e));
      setReopen(f.reopen);
      setStarting(false);
    }
  }

  return (
    <Panel
      title={t("preflight.title")}
      subtitle={t("preflight.subtitle")}
      footer={
        <>
          <p className="panel__footer-info" aria-live="polite">
            {result && (
              <span>
                {t("preflight.summary", { errors: n("error"), warnings: n("warning"), infos: n("info") })} ·{" "}
                {t("preflight.estimate", {
                  size: formatBytes(result.total_bytes),
                  time: t("select.minutes", { n: Math.max(1, Math.ceil(result.estimate_secs / 60)) }),
                })}
              </span>
            )}
            {result && n("error") > 0 && <strong className="preflight__blocked">{t("preflight.blocked")}</strong>}
            {error && (
              <strong className="preflight__blocked" role="alert">
                {error}
              </strong>
            )}
          </p>
          <button className="btn" onClick={() => step("kiem-tra", -1)}>
            {t("common.back")}
          </button>
          {reopen && (
            <button
              className="btn"
              onClick={() => {
                forgetPackage();
                requestReopen();
                go("chao-mung");
              }}
            >
              {t("preflight.startError.reopen")}
            </button>
          )}
          <button className="btn" disabled={checking || starting} onClick={check}>
            <RefreshCw size={16} aria-hidden="true" />
            {t("preflight.recheck")}
          </button>
          <button
            className="btn btn--primary"
            disabled={blocked || checking || starting}
            aria-describedby={warnPackage ? PACKAGE_WARNING : undefined}
            onClick={start}
          >
            {t("preflight.start")}
          </button>
        </>
      }
    >
      {warnPackage && <PackageWarning link={link} />}
      {checking && !result && (
        <p className="muted" role="status">
          {t("preflight.checking")}
        </p>
      )}
      {result && (
        <ul className="preflight" aria-busy={checking}>
          {result.checks.map((c, i) => {
            const Icon = ICON[c.severity];
            return (
              <li key={`${c.code}-${i}`} className="preflight__item" data-severity={c.severity} data-code={c.code}>
                <Icon size={22} strokeWidth={1.75} className="preflight__icon" aria-hidden="true" />
                <span className="sr-only">{t(`preflight.severity.${c.severity}`)}: </span>
                <div className="row__main">
                  <p className="row__title">{c.title}</p>
                  {c.detail && <p className="muted preflight__detail">{c.detail}</p>}
                </div>
              </li>
            );
          })}
        </ul>
      )}
    </Panel>
  );
}

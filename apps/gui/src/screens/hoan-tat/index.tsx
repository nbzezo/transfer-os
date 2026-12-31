import { useEffect, useState } from "react";
import { CircleAlert, CircleCheck, FileText, LoaderCircle, Undo2 } from "lucide-react";
import { formatNumber, t, type Key } from "../../i18n";
import { call, expect, IpcFailure, useIpcEvent, type ItemStatus, type Progress, type Report } from "../../ipc";
import { go } from "../../nav";
import { Panel } from "../../ui/Panel";
import { Sheet } from "../../ui/Sheet";
import { setUiState, uiState } from "../../uiState.ts";
import { launchRows } from "./launch.ts";
import "./style.css";

const STATUSES: ItemStatus[] = ["done", "skipped", "failed", "manual"];
const message = (e: unknown) => (e instanceof IpcFailure ? e.message : String(e));

export function Done() {
  const packageId = uiState().finished_package ?? null;
  const [report, setReport] = useState<Report>();
  const [error, setError] = useState<string | undefined>(packageId ? undefined : t("done.noTransfer"));
  const [doneTodos, setDoneTodos] = useState<number[]>([]);
  const [confirmUndo, setConfirmUndo] = useState(false);
  const [undo, setUndo] = useState<"idle" | "running" | "done">("idle");
  const [undoProgress, setUndoProgress] = useState<Progress>();

  useEffect(() => {
    if (!packageId) return;
    call({ method: "get_report", params: { package_id: packageId } })
      .then((r) => setReport(expect(r, "report")))
      .catch((e) => setError(message(e)));
  }, [packageId]);

  // The transfer is over, so on this screen only a rollback emits these events.
  useIpcEvent((e) => {
    if (e.event === "progress" && e.data.phase === "rolling_back") setUndoProgress(e.data);
    else if (e.event === "finished" && e.data.package_id === packageId) {
      setUiState({ finished_package: undefined });
      setUndo("done");
    }
  });

  async function rollback() {
    setConfirmUndo(false);
    setError(undefined);
    setUndo("running");
    try {
      await call({ method: "rollback", params: { package_id: packageId! } });
    } catch (e) {
      setError(message(e));
      setUndo("idle");
    }
  }

  const toggle = (i: number, on: boolean) => setDoneTodos((d) => (on ? [...d, i] : d.filter((x) => x !== i)));
  const count = (s: ItemStatus) => report?.results.filter((r) => r.status === s).length ?? 0;
  const notes = report?.results.filter((r) => r.status !== "done" && r.message) ?? [];
  const launches = launchRows(report);
  const minutes = report ? Math.max(1, Math.round((report.finished_unix - report.started_unix) / 60)) : 0;
  const undoPercent = undoProgress?.total_items
    ? Math.floor((undoProgress.done_items / undoProgress.total_items) * 100)
    : 0;

  const hero =
    undo === "running" ? (
      <>
        <LoaderCircle size={64} strokeWidth={1.25} className="spin done__busy" aria-hidden="true" />
        <h1 id="panel-title" className="panel__title" tabIndex={-1}>
          {t("done.undoing")}
        </h1>
        <div
          className="progress done__undo-bar"
          role="progressbar"
          aria-valuenow={undoPercent}
          aria-valuemin={0}
          aria-valuemax={100}
          aria-label={t("done.undoing")}
        >
          <div className="progress__bar" style={{ width: `${undoPercent}%` }} />
        </div>
        <p className="muted" aria-live="polite">
          {t("done.undoCount", {
            done: formatNumber(undoProgress?.done_items ?? 0),
            total: formatNumber(undoProgress?.total_items ?? 0),
          })}
        </p>
      </>
    ) : undo === "done" ? (
      <>
        <Undo2 size={64} strokeWidth={1.25} className="done__icon" aria-hidden="true" />
        <h1 id="panel-title" className="panel__title" tabIndex={-1}>
          {t("done.undone")}
        </h1>
        <p className="muted" role="status">
          {t("done.undoneBody")}
        </p>
      </>
    ) : (
      <>
        <CircleCheck size={64} strokeWidth={1.25} className="done__icon" aria-hidden="true" />
        <h1 id="panel-title" className="panel__title" tabIndex={-1}>
          {t("done.title")}
        </h1>
        {report && (
          <>
            <p className="muted">
              {t("done.summary", {
                ...Object.fromEntries(STATUSES.map((s) => [s, formatNumber(count(s))])),
                time: t("select.minutes", { n: minutes }),
              })}
            </p>
            {notes.length > 0 && (
              <ul className="done__notes">
                {notes.map((r) => (
                  <li key={r.id} data-status={r.status}>
                    {r.message}
                  </li>
                ))}
              </ul>
            )}
          </>
        )}
      </>
    );

  return (
    <>
      <Panel
        footer={
          <>
            <p className="panel__footer-info">
              {error && (
                <strong className="done__error" role="alert">
                  {error}
                </strong>
              )}
            </p>
            {undo === "idle" && report && (
              <button className="btn btn--danger" onClick={() => setConfirmUndo(true)}>
                <Undo2 size={16} aria-hidden="true" />
                {t("done.undo")}
              </button>
            )}
            <button className="btn">
              <FileText size={16} aria-hidden="true" />
              {t("done.openReport")}
            </button>
            <button className="btn btn--primary" disabled={undo === "running"} onClick={() => go("chao-mung")}>
              {t("common.done")}
            </button>
          </>
        }
      >
        <div className="done">
          <div className="done__hero">{hero}</div>

          {undo !== "done" && report && (report.manual_tasks.length > 0 || launches.length > 0) && (
            <div className="done__side">
              {report.manual_tasks.length > 0 && (
                <section className="card done__todo" aria-labelledby="todo-title">
                  <div className="done__todo-head">
                    <h2 id="todo-title" className="card__title">
                      {t("done.todoTitle")}
                    </h2>
                    <span className="faint" aria-live="polite">
                      {t("done.todoProgress", { done: doneTodos.length, total: report.manual_tasks.length })}
                    </span>
                  </div>
                  <p className="muted done__todo-hint">{t("done.todoHint")}</p>
                  <ul className="done__list">
                    {report.manual_tasks.map((task, i) => (
                      <li key={i}>
                        <label className="done__check">
                          <input
                            type="checkbox"
                            checked={doneTodos.includes(i)}
                            onChange={(e) => toggle(i, e.target.checked)}
                          />
                          <span>
                            <span className="done__task-title">{task.title}</span>
                            <span className="muted done__task-detail">{task.detail}</span>
                          </span>
                        </label>
                      </li>
                    ))}
                  </ul>
                </section>
              )}
              {launches.length > 0 && (
                <section className="card done__launch" aria-labelledby="launch-title">
                  <h2 id="launch-title" className="card__title">
                    {t("done.launch.title")}
                  </h2>
                  <p className="muted done__todo-hint">{t("done.launch.hintText")}</p>
                  <ul className="done__list">
                    {launches.map((row) => (
                      <li key={row.app} className="done__launch-row" data-passed={row.passed}>
                        {row.passed ? (
                          <CircleCheck size={16} className="done__launch-icon" aria-hidden="true" />
                        ) : (
                          <CircleAlert size={16} className="done__launch-icon" aria-hidden="true" />
                        )}
                        <span>
                          <span className="done__task-title">
                            {row.name}: {t(row.passed ? "done.launch.passed" : "done.launch.failed")}
                          </span>
                          <span className="muted done__task-detail">{t(row.hint.key as Key, row.hint.vars)}</span>
                        </span>
                      </li>
                    ))}
                  </ul>
                </section>
              )}
            </div>
          )}
        </div>
      </Panel>

      <Sheet open={confirmUndo} onClose={() => setConfirmUndo(false)} label={t("done.undoTitle")}>
        <div className="sheet__header">
          <Undo2 size={28} className="done__undo-icon" aria-hidden="true" />
          <div className="row__main">
            <h2 className="card__title">{t("done.undoTitle")}</h2>
            <p className="muted done__undo-body">{t("done.undoBody")}</p>
            <p className="muted done__undo-body">{t("done.undoProfile")}</p>
          </div>
        </div>
        <div className="sheet__footer">
          <button className="btn" onClick={() => setConfirmUndo(false)} autoFocus>
            {t("common.cancel")}
          </button>
          <button className="btn btn--primary btn--destructive" onClick={rollback}>
            {t("done.undoConfirm")}
          </button>
        </div>
      </Sheet>
    </>
  );
}

import { useState } from "react";
import { CircleCheck, FileText, ShieldCheck, Undo2 } from "lucide-react";
import { formatBytes, formatNumber, t, type Key } from "../../i18n";
import { go } from "../../nav";
import { Panel } from "../../ui/Panel";
import { Sheet } from "../../ui/Sheet";
import mock from "./mock.json";
import "./style.css";

export function Done() {
  const [doneTodos, setDoneTodos] = useState<string[]>([]);
  const [confirmUndo, setConfirmUndo] = useState(false);
  const toggle = (code: string, on: boolean) =>
    setDoneTodos((d) => (on ? [...d, code] : d.filter((c) => c !== code)));

  return (
    <>
      <Panel
        footer={
          <>
            <span className="panel__footer-info" />
            <button className="btn btn--danger" onClick={() => setConfirmUndo(true)}>
              <Undo2 size={16} aria-hidden="true" />
              {t("done.undo")}
            </button>
            <button className="btn">
              <FileText size={16} aria-hidden="true" />
              {t("done.openReport")}
            </button>
            <button className="btn btn--primary" onClick={() => go("chao-mung")}>
              {t("common.done")}
            </button>
          </>
        }
      >
        <div className="done">
          <div className="done__hero">
            <CircleCheck size={64} strokeWidth={1.25} className="done__icon" aria-hidden="true" />
            <h1 id="panel-title" className="panel__title" tabIndex={-1}>
              {t("done.title")}
            </h1>
            <p className="muted">
              {t("done.summary", {
                size: formatBytes(mock.bytes),
                files: formatNumber(mock.files),
                apps: mock.apps,
                settings: mock.settings,
                time: t("select.minutes", { n: mock.minutes }),
              })}
            </p>
            <p className="done__verified">
              <ShieldCheck size={16} aria-hidden="true" /> {t("done.verified")}
            </p>
            <button className="btn btn--plain done__skipped">{t("done.skipped", { n: mock.skipped })}</button>
          </div>

          <section className="card done__todo" aria-labelledby="todo-title">
            <div className="done__todo-head">
              <h2 id="todo-title" className="card__title">
                {t("done.todoTitle")}
              </h2>
              <span className="faint" aria-live="polite">
                {t("done.todoProgress", { done: doneTodos.length, total: mock.todo.length })}
              </span>
            </div>
            <p className="muted done__todo-hint">{t("done.todoHint")}</p>
            <ul className="done__list">
              {mock.todo.map((item) => (
                <li key={item.code}>
                  <label className="done__check">
                    <input
                      type="checkbox"
                      checked={doneTodos.includes(item.code)}
                      onChange={(e) => toggle(item.code, e.target.checked)}
                    />
                    <span>{t(`done.todo.${item.code}` as Key, item.params)}</span>
                  </label>
                </li>
              ))}
            </ul>
          </section>
        </div>
      </Panel>

      <Sheet open={confirmUndo} onClose={() => setConfirmUndo(false)} label={t("done.undoTitle")}>
        <div className="sheet__header">
          <Undo2 size={28} className="done__undo-icon" aria-hidden="true" />
          <div className="row__main">
            <h2 className="card__title">{t("done.undoTitle")}</h2>
            <p className="muted done__undo-body">{t("done.undoBody")}</p>
          </div>
        </div>
        <div className="sheet__footer">
          <button className="btn" onClick={() => setConfirmUndo(false)} autoFocus>
            {t("common.cancel")}
          </button>
          <button className="btn btn--primary btn--destructive" onClick={() => setConfirmUndo(false)}>
            {t("done.undoConfirm")}
          </button>
        </div>
      </Sheet>
    </>
  );
}

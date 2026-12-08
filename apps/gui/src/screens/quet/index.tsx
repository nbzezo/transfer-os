import { AppWindow, Circle, CircleCheck, FolderOpen, LoaderCircle, Printer, SlidersHorizontal, Users } from "lucide-react";
import { formatBytes, formatNumber, t } from "../../i18n";
import { step } from "../../nav";
import { Panel } from "../../ui/Panel";
import mock from "./mock.json";
import "./style.css";

const ICONS = { users: Users, files: FolderOpen, apps: AppWindow, settings: SlidersHorizontal, network: Printer };
type Cat = keyof typeof ICONS;
type State = "done" | "running" | "pending";
type Category = { id: string; n?: number; bytes?: number; done?: number; total?: number };

function detail(c: Category) {
  if (c.id === "users" && c.n) return t("scan.detail.users", { n: c.n });
  if (c.bytes !== undefined && c.n !== undefined)
    return t("scan.detail.files", { size: formatBytes(c.bytes), n: formatNumber(c.n) });
  if (c.total) return t("scan.detail.progress", { done: c.done ?? 0, total: c.total });
  return "";
}

const R = 88;
const C = 2 * Math.PI * R;

export function Scan() {
  return (
    <Panel
      title={t("scan.title")}
      subtitle={t("scan.subtitle")}
      footer={
        <>
          <span className="panel__footer-info" />
          <button className="btn" onClick={() => step("quet", -1)}>
            {t("common.cancel")}
          </button>
          {/* Mockup: enabled so reviewers can move on; the real screen enables it at 100%. */}
          <button className="btn btn--primary" onClick={() => step("quet", 1)}>
            {t("common.continue")}
          </button>
        </>
      }
    >
      <div className="scan">
        <div
          className="scan__ring"
          role="progressbar"
          aria-valuenow={mock.percent}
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
              strokeDashoffset={C * (1 - mock.percent / 100)}
            />
          </svg>
          <div className="scan__ring-label">
            <span className="scan__percent">{mock.percent}%</span>
            <span className="muted">{t("scan.remaining", { time: t("select.minutes", { n: mock.remainingMinutes }) })}</span>
          </div>
        </div>

        <div className="scan__side">
          <ul className="list">
            {mock.categories.map((c) => {
              const Icon = ICONS[c.id as Cat];
              const state = c.state as State;
              return (
                <li key={c.id} className="row" data-state={state}>
                  <span className="tile">
                    <Icon size={18} strokeWidth={1.75} />
                  </span>
                  <span className="row__main">
                    <span className="row__title">{t(`scan.cat.${c.id as Cat}`)}</span>
                    {detail(c) && <span className="row__sub">{detail(c)}</span>}
                  </span>
                  <span className="scan__state">
                    {state === "done" && <CircleCheck size={18} className="scan__ok" aria-hidden="true" />}
                    {state === "running" && <LoaderCircle size={18} className="spin" aria-hidden="true" />}
                    {state === "pending" && <Circle size={18} className="faint" aria-hidden="true" />}
                    <span className={state === "done" ? "sr-only" : "muted"}>{t(`scan.state.${state}`)}</span>
                  </span>
                </li>
              );
            })}
          </ul>
          <p className="scan__now">
            <span className="faint">{t("scan.now")}</span>
            <span className="mono scan__path" title={mock.current}>
              {mock.current}
            </span>
          </p>
        </div>
      </div>
    </Panel>
  );
}

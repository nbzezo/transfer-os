import { useRef, useState, type KeyboardEvent } from "react";
import { Copy, FolderOpen, Plus, X } from "lucide-react";
import { t } from "../../i18n";
import { leaveSettings } from "../../nav";
import { Panel } from "../../ui/Panel";
import mock from "./mock.json";
import "./style.css";

const TABS = ["settings", "log"] as const;
type Tab = (typeof TABS)[number];
type Level = "info" | "warn" | "error";

export function SettingsLog() {
  const [tab, setTab] = useState<Tab>("settings");
  const [excluded, setExcluded] = useState(mock.excluded);
  const [draft, setDraft] = useState("");
  const tabRefs = useRef<Record<Tab, HTMLButtonElement | null>>({ settings: null, log: null });

  // ARIA tabs: arrow keys move between tabs, Tab moves into the panel.
  const onTabKey = (e: KeyboardEvent) => {
    if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
    const next = TABS[(TABS.indexOf(tab) + 1) % TABS.length];
    setTab(next);
    tabRefs.current[next]?.focus();
  };

  return (
    <Panel
      title={t("settings.title")}
      footer={
        <>
          <span className="panel__footer-info" />
          <button className="btn btn--primary" onClick={leaveSettings}>
            {t("common.done")}
          </button>
        </>
      }
    >
      <div className="settings__tabs" role="tablist" aria-label={t("settings.tabs")} onKeyDown={onTabKey}>
        {TABS.map((id) => (
          <button
            key={id}
            ref={(el) => {
              tabRefs.current[id] = el;
            }}
            role="tab"
            id={`tab-${id}`}
            aria-selected={tab === id}
            aria-controls={`tabpanel-${id}`}
            tabIndex={tab === id ? 0 : -1}
            className="settings__tab"
            onClick={() => setTab(id)}
          >
            {id === "settings" ? t("settings.tabSettings") : t("settings.tabLog")}
          </button>
        ))}
      </div>

      {tab === "settings" ? (
        <div role="tabpanel" id="tabpanel-settings" aria-labelledby="tab-settings" className="settings">
          <h2 className="section-title">{t("settings.network")}</h2>
          <div className="list">
            <div className="row">
              <label htmlFor="port" className="row__main">
                <span className="row__title">{t("settings.port")}</span>
                <span className="row__sub">{t("settings.portHint", { port: mock.port })}</span>
              </label>
              <input
                id="port"
                className="input mono settings__port"
                type="number"
                min={1024}
                max={65535}
                defaultValue={mock.port}
              />
            </div>
            <div className="row">
              <label htmlFor="discoverable" className="row__main row__title">
                {t("settings.discoverable")}
              </label>
              <input
                id="discoverable"
                type="checkbox"
                role="switch"
                className="switch"
                defaultChecked={mock.discoverable}
              />
            </div>
          </div>

          <h2 className="section-title">{t("settings.excluded")}</h2>
          <p className="faint settings__hint">{t("settings.excludedHint")}</p>
          <ul className="list">
            {excluded.map((item) => (
              <li key={item} className="row">
                <span className="row__main mono">{item}</span>
                <button
                  className="btn btn--plain btn--icon"
                  aria-label={t("settings.remove", { item })}
                  title={t("settings.remove", { item })}
                  onClick={() => setExcluded((x) => x.filter((i) => i !== item))}
                >
                  <X size={16} />
                </button>
              </li>
            ))}
          </ul>
          <form
            className="settings__add"
            onSubmit={(e) => {
              e.preventDefault();
              const v = draft.trim();
              if (v && !excluded.includes(v)) setExcluded((x) => [...x, v]);
              setDraft("");
            }}
          >
            <input
              className="input mono"
              aria-label={t("settings.addPlaceholder")}
              placeholder={t("settings.addPlaceholder")}
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
            />
            <button className="btn" type="submit">
              <Plus size={16} aria-hidden="true" />
              {t("settings.add")}
            </button>
          </form>
        </div>
      ) : (
        <div role="tabpanel" id="tabpanel-log" aria-labelledby="tab-log" className="settings">
          <div className="settings__log-head">
            <h2 className="section-title">{t("settings.log")}</h2>
            <div className="settings__log-actions">
              <button className="btn">
                <FolderOpen size={16} aria-hidden="true" />
                {t("settings.openLogFolder")}
              </button>
              <button className="btn">
                <Copy size={16} aria-hidden="true" />
                {t("settings.copyLog")}
              </button>
            </div>
          </div>
          {/* Log messages stay in English (AGENTS.md: technical logs in English). */}
          <ol className="list settings__log" lang="en">
            {mock.log.map((l, i) => (
              <li key={i} className="settings__log-row" data-level={l.level}>
                <span className="faint">{l.time}</span>
                <span className="settings__level" lang="vi">
                  {t(`settings.logLevel.${l.level as Level}`)}
                </span>
                <span className="settings__msg">{l.message}</span>
              </li>
            ))}
          </ol>
        </div>
      )}
    </Panel>
  );
}

import { useState } from "react";
import {
  AppWindow,
  ChevronRight,
  FolderOpen,
  KeyRound,
  Search,
  SlidersHorizontal,
  User,
  Users,
  type LucideIcon,
} from "lucide-react";
import { formatBytes, formatNumber, t, type Key } from "../../i18n";
import { step } from "../../nav";
import { Panel } from "../../ui/Panel";
import { Sheet } from "../../ui/Sheet";
import { Tag, type TagColor } from "../../ui/Tag";
import mock from "./mock.json";
import "./style.css";

type Section = "users" | "apps" | "files" | "settings";
type App = (typeof mock.apps)[number];

const SECTIONS: { id: Section; icon: LucideIcon }[] = [
  { id: "users", icon: Users },
  { id: "apps", icon: AppWindow },
  { id: "files", icon: FolderOpen },
  { id: "settings", icon: SlidersHorizontal },
];

/** Initial check state for every selectable thing, keyed `section:id` or `app:id:folder|reg:index`. */
function initialChecks() {
  const c: Record<string, boolean> = {};
  mock.users.forEach((u) => (c[`users:${u.id}`] = u.checked));
  mock.files.forEach((f) => (c[`files:${f.id}`] = f.checked));
  mock.settings.forEach((s) => (c[`settings:${s.id}`] = s.checked));
  mock.apps.forEach((a) => {
    a.folders.forEach((f, i) => (c[`app:${a.id}:folder:${i}`] = f.checked));
    a.registry.forEach((r, i) => (c[`app:${a.id}:reg:${i}`] = r.checked));
  });
  return c;
}

const appParts = (a: App) => [
  ...a.folders.map((_, i) => `app:${a.id}:folder:${i}`),
  ...a.registry.map((_, i) => `app:${a.id}:reg:${i}`),
];

export function Select() {
  const [section, setSection] = useState<Section>("apps");
  const [checks, setChecks] = useState(initialChecks);
  const [query, setQuery] = useState("");
  const [openApp, setOpenApp] = useState<App | null>(null);

  const set = (keys: string[], value: boolean) =>
    setChecks((c) => ({ ...c, ...Object.fromEntries(keys.map((k) => [k, value])) }));

  const appBytes = (a: App) => a.folders.reduce((s, f, i) => s + (checks[`app:${a.id}:folder:${i}`] ? f.bytes : 0), 0);
  const appState = (a: App) => {
    const parts = appParts(a).map((k) => checks[k]);
    return { all: parts.length > 0 && parts.every(Boolean), some: parts.some(Boolean) };
  };

  // shortcut: user profile bytes overlap with files, so only files + apps count toward the total; the planner computes the real number.
  const total =
    mock.files.reduce((s, f) => s + (checks[`files:${f.id}`] ? f.bytes : 0), 0) +
    mock.apps.reduce((s, a) => s + appBytes(a), 0);
  const minutes = Math.ceil(total / mock.bytesPerSecond / 60);

  const match = (text: string) => text.toLowerCase().includes(query.trim().toLowerCase());
  const count = (s: Section) => {
    const keys =
      s === "apps"
        ? mock.apps.map((a) => appState(a).some)
        : Object.entries(checks)
            .filter(([k]) => k.startsWith(`${s}:`))
            .map(([, v]) => v);
    return keys.filter(Boolean).length;
  };

  return (
    <>
      <nav className="sidebar glass" aria-label={t("select.sections")}>
        <ul>
          {SECTIONS.map(({ id, icon: Icon }) => (
            <li key={id}>
              <button
                className="sidebar__item"
                aria-current={section === id ? "page" : undefined}
                onClick={() => {
                  setSection(id);
                  setQuery("");
                }}
              >
                <Icon size={18} strokeWidth={1.75} aria-hidden="true" />
                <span className="sidebar__label">{t(`select.section.${id}`)}</span>
                <span className="sidebar__count">{count(id)}</span>
              </button>
            </li>
          ))}
        </ul>
        <div className="sidebar__route">
          <span className="faint">{t("select.from")}</span> {mock.source}
          <br />
          <span className="faint">{t("select.to")}</span> {t("select.thisPc")}
        </div>
      </nav>

      <Panel
        className="select"
        title={t(`select.section.${section}`)}
        footer={
          <>
            <p className="panel__footer-info">
              <span>
                {t("select.total")} <strong>{formatBytes(total)}</strong>
              </span>
              <span>
                {t("select.free")} <strong>{formatBytes(mock.freeBytes)}</strong>
              </span>
              <span>
                {t("select.eta")}{" "}
                <strong>
                  {t("select.etaVia", {
                    time: t("select.minutes", { n: minutes }),
                    via: t(`connect.via.${mock.via}` as Key).toLowerCase(),
                  })}
                </strong>
              </span>
            </p>
            <button className="btn" onClick={() => step("chon", -1)}>
              {t("common.back")}
            </button>
            <button className="btn btn--primary" onClick={() => step("chon", 1)}>
              {t("common.continue")}
            </button>
          </>
        }
      >
        <div className="select__toolbar">
          <label className="select__search">
            <Search size={16} aria-hidden="true" />
            <span className="sr-only">{t("select.search")}</span>
            <input
              className="input"
              type="search"
              placeholder={t("select.search")}
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
          </label>
        </div>

        <ul className="list">
          {section === "users" &&
            mock.users
              .filter((u) => match(u.account + u.fullName))
              .map((u) => (
                <li key={u.id} className="row">
                  <input
                    type="checkbox"
                    id={`chk-${u.id}`}
                    checked={checks[`users:${u.id}`]}
                    onChange={(e) => set([`users:${u.id}`], e.target.checked)}
                  />
                  <span className="tile">
                    <User size={18} strokeWidth={1.75} />
                  </span>
                  <label className="row__main" htmlFor={`chk-${u.id}`}>
                    <span className="row__title">{u.fullName}</span>
                    <span className="row__sub">{u.account}</span>
                  </label>
                  <label className="select__map">
                    <span className="faint">{t("select.mapTo")}</span>
                    <select className="input" defaultValue={u.mapTo}>
                      <option value="">{t("select.newUser")}</option>
                      {mock.targets.map((a) => (
                        <option key={a}>{a}</option>
                      ))}
                    </select>
                  </label>
                  <span className="row__meta">{formatBytes(u.bytes)}</span>
                </li>
              ))}

          {section === "apps" &&
            mock.apps
              .filter((a) => match(a.name + a.publisher))
              .map((a) => {
                const st = appState(a);
                const manual = a.method === "manual";
                return (
                  <li key={a.id} className="row">
                    <input
                      type="checkbox"
                      aria-label={a.name}
                      checked={st.all}
                      ref={(el) => {
                        if (el) el.indeterminate = st.some && !st.all;
                      }}
                      disabled={manual}
                      onChange={(e) => set(appParts(a), e.target.checked)}
                    />
                    <button
                      className="row--button select__app"
                      aria-label={t("select.details", { name: a.name })}
                      aria-describedby={`tag-${a.id}`}
                      onClick={() => setOpenApp(a)}
                    >
                      <span className="tile">{a.name.charAt(0)}</span>
                      <span className="row__main">
                        <span className="row__title">{a.name}</span>
                        <span className="row__sub">
                          {a.publisher} · {a.version}
                        </span>
                      </span>
                      <Tag id={`tag-${a.id}`} color={a.tag as TagColor} reason={a.reason} />
                      <span className="row__meta select__size">{a.folders.length ? formatBytes(appBytes(a)) : "—"}</span>
                      <ChevronRight size={16} className="faint" aria-hidden="true" />
                    </button>
                  </li>
                );
              })}

          {section === "files" &&
            mock.files
              .filter((f) => match(f.path))
              .map((f) => (
                <li key={f.id} className="row">
                  <input
                    type="checkbox"
                    id={`chk-${f.id}`}
                    checked={checks[`files:${f.id}`]}
                    onChange={(e) => set([`files:${f.id}`], e.target.checked)}
                  />
                  <span className="tile">
                    <FolderOpen size={18} strokeWidth={1.75} />
                  </span>
                  <label className="row__main" htmlFor={`chk-${f.id}`}>
                    <span className="row__title">
                      {f.known ? t(`select.folder.${f.known}` as Key) : f.path.split("\\").pop()}
                    </span>
                    <span className="row__sub mono">{f.path}</span>
                  </label>
                  <span className="row__meta">{t("select.fileCount", { n: formatNumber(f.count) })}</span>
                  <span className="row__meta select__size">{formatBytes(f.bytes)}</span>
                </li>
              ))}

          {section === "settings" &&
            mock.settings
              .filter((s) => match(t(`select.setting.${s.id}` as Key) + s.detail))
              .map((s) => (
                <li key={s.id} className="row">
                  <input
                    type="checkbox"
                    id={`chk-${s.id}`}
                    checked={checks[`settings:${s.id}`]}
                    onChange={(e) => set([`settings:${s.id}`], e.target.checked)}
                  />
                  <span className="tile">
                    <SlidersHorizontal size={18} strokeWidth={1.75} />
                  </span>
                  <label className="row__main" htmlFor={`chk-${s.id}`}>
                    <span className="row__title">{t(`select.setting.${s.id}` as Key)}</span>
                    {s.detail && <span className="row__sub">{s.detail}</span>}
                  </label>
                </li>
              ))}
        </ul>
      </Panel>

      <Sheet open={openApp !== null} onClose={() => setOpenApp(null)} label={openApp?.name ?? ""}>
        {openApp && (
          <AppSheet app={openApp} checks={checks} set={set} onDone={() => setOpenApp(null)} />
        )}
      </Sheet>
    </>
  );
}

function AppSheet({
  app,
  checks,
  set,
  onDone,
}: {
  app: App;
  checks: Record<string, boolean>;
  set: (keys: string[], v: boolean) => void;
  onDone: () => void;
}) {
  return (
    <>
      <div className="sheet__header">
        <span className="tile select__sheet-tile">{app.name.charAt(0)}</span>
        <div className="row__main">
          <h2 className="card__title">{app.name}</h2>
          <p className="muted">
            {app.publisher} · {app.version}
          </p>
        </div>
        <Tag color={app.tag as TagColor} reason={app.reason} />
      </div>
      <div className="sheet__body">
        <h3 className="section-title">{t("select.sheet.method")}</h3>
        <p className="select__method">
          {t(`select.method.${app.method}` as Key, { id: app.winget })}
          <br />
          <span className="faint">{t(`tags.reason.${app.reason}` as Key)}</span>
        </p>

        {app.folders.length > 0 && (
          <>
            <h3 className="section-title">{t("select.sheet.folders")}</h3>
            <ul className="list">
              {app.folders.map((f, i) => {
                const k = `app:${app.id}:folder:${i}`;
                return (
                  <li key={k} className="row">
                    <input type="checkbox" id={k} checked={checks[k]} onChange={(e) => set([k], e.target.checked)} />
                    <FolderOpen size={16} className="faint" aria-hidden="true" />
                    <label htmlFor={k} className="row__main mono select__path">
                      {f.path}
                    </label>
                    <span className="row__meta">{formatBytes(f.bytes)}</span>
                  </li>
                );
              })}
            </ul>
          </>
        )}

        {app.registry.length > 0 && (
          <>
            <h3 className="section-title">{t("select.sheet.registry")}</h3>
            <ul className="list">
              {app.registry.map((r, i) => {
                const k = `app:${app.id}:reg:${i}`;
                return (
                  <li key={k} className="row">
                    <input type="checkbox" id={k} checked={checks[k]} onChange={(e) => set([k], e.target.checked)} />
                    <KeyRound size={16} className="faint" aria-hidden="true" />
                    <label htmlFor={k} className="row__main mono select__path">
                      {r.key}
                    </label>
                    <span className="row__meta">{t("select.sheet.values", { n: r.values })}</span>
                  </li>
                );
              })}
            </ul>
          </>
        )}
      </div>
      <div className="sheet__footer">
        <button className="btn btn--primary" onClick={onDone}>
          {t("common.done")}
        </button>
      </div>
    </>
  );
}

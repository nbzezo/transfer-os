import { useEffect, useMemo, useState } from "react";
import {
  AppWindow,
  ChevronDown,
  ChevronRight,
  FileText,
  FolderOpen,
  KeyRound,
  Search,
  SlidersHorizontal,
  User,
  Users,
  type LucideIcon,
} from "lucide-react";
import {
  call,
  expect,
  IpcFailure,
  type AppRecord,
  type Item,
  type ItemId,
  type Manifest,
  type Sid,
  type TargetInfo,
} from "../../ipc";
import { formatBytes, formatNumber, t } from "../../i18n";
import { step } from "../../nav";
import { Panel } from "../../ui/Panel";
import { Sheet } from "../../ui/Sheet";
import { Tag } from "../../ui/Tag";
import { scan, scanned } from "../quet/scan";
import {
  accountName,
  buildPlan,
  fileSize,
  groups,
  initial,
  itemLabel,
  movable,
  needByDrive,
  withIds,
  type Group,
} from "./model";
import { VirtualList } from "./VirtualList";
import "./style.css";

type Section = "users" | "apps" | "files" | "settings";

const SECTIONS: { id: Section; icon: LucideIcon }[] = [
  { id: "users", icon: Users },
  { id: "apps", icon: AppWindow },
  { id: "files", icon: FolderOpen },
  { id: "settings", icon: SlidersHorizontal },
];

const KIND_ICON: Record<Item["kind"]["type"], LucideIcon> = {
  file: FileText,
  directory: FolderOpen,
  registry_key: KeyRound,
  setting: SlidersHorizontal,
};

/** Waits for the scan (also when opened straight from #/chon), then shows the chooser. */
export function Select() {
  const [manifest, setManifest] = useState(scanned);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (manifest) return;
    let live = true;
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
  }, [manifest]);

  if (manifest) return <Chooser m={manifest} />;
  return (
    <Panel title={t("select.title")}>
      <p className={error ? "select__error" : "muted"} role={error ? "alert" : "status"}>
        {error ?? t("select.loading")}
      </p>
    </Panel>
  );
}

type Row = { user: Sid } | { app: AppRecord } | { group: Group; expanded: boolean } | { item: Item };

function Chooser({ m }: { m: Manifest }) {
  const [start] = useState(() => initial(m));
  const [selected, setSelected] = useState(start.selected);
  const [apps, setApps] = useState(start.apps);
  const [targets, setTargets] = useState(start.targets);
  const [section, setSection] = useState<Section>("apps");
  const [query, setQuery] = useState("");
  const [open, setOpen] = useState(new Set<string>());
  const [openApp, setOpenApp] = useState<AppRecord | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const data = useMemo(() => {
    const owned = new Map<Sid, ItemId[]>();
    const userBytes = new Map<Sid, number>();
    for (const i of m.items) {
      if (!i.owner) continue;
      if (!owned.has(i.owner)) owned.set(i.owner, []);
      owned.get(i.owner)!.push(i.id);
      userBytes.set(i.owner, (userBytes.get(i.owner) ?? 0) + fileSize(i));
    }
    return {
      byId: new Map(m.items.map((i) => [i.id, i])),
      labels: new Map(m.items.map((i) => [i.id, itemLabel(i, m.users)])),
      lower: new Map(m.items.map((i) => [i.id, itemLabel(i, m.users).toLowerCase()])),
      users: new Map(m.users.map((u) => [u.sid, u])),
      owned,
      userBytes,
      ...groups(m),
    };
  }, [m]);

  // Parts of apps that stay behind: a user's checkbox must not pull them back in.
  const offParts = useMemo(
    () => new Set(m.apps.filter((a) => !apps.has(a.id)).flatMap((a) => a.components)),
    [m, apps],
  );
  const userIds = (sid: Sid) => (data.owned.get(sid) ?? []).filter((id) => !offParts.has(id));

  const total = useMemo(() => m.items.reduce((s, i) => s + (selected.has(i.id) ? fileSize(i) : 0), 0), [m, selected]);
  const [target, setTarget] = useState<TargetInfo | null>(null);
  const refreshTarget = () =>
    call({ method: "target_info" }).then(
      (r) => setTarget(expect(r, "target_info")),
      () => setTarget(null), // advisory only: Kiểm tra trước gives the verdict
    );
  useEffect(() => {
    refreshTarget();
  }, []);
  const drives = useMemo(() => (target ? needByDrive(m, selected, target) : []), [m, selected, target]);
  const counts = useMemo(() => {
    const n = (gs: Group[]) => gs.reduce((s, g) => s + g.items.filter((i) => selected.has(i.id)).length, 0);
    return {
      users: m.users.filter((u) => data.owned.get(u.sid)?.some((id) => selected.has(id))).length,
      apps: apps.size,
      files: n(data.files),
      settings: n(data.settings),
    };
  }, [m, data, selected, apps]);

  const q = query.trim().toLowerCase();
  const rows = useMemo((): Row[] => {
    const hit = (text: string) => text.toLowerCase().includes(q);
    switch (section) {
      case "users":
        return m.users.filter((u) => hit(u.account + u.profile_dir)).map((u) => ({ user: u.sid }));
      case "apps":
        return m.apps.filter((a) => hit(a.name + (a.publisher ?? ""))).map((app) => ({ app }));
      case "files":
      case "settings":
        // A matching group shows all its items; otherwise only matching items, under their open group.
        return data[section].flatMap((g) => {
          const all = !q || hit(g.name);
          const items = all ? g.items : g.items.filter((i) => data.lower.get(i.id)!.includes(q));
          if (items.length === 0) return [];
          const expanded = open.has(g.key) || !all;
          return [{ group: g, expanded }, ...(expanded ? items.map((item) => ({ item })) : [])];
        });
    }
  }, [m, data, section, q, open]);

  const set = (ids: ItemId[], on: boolean) => setSelected((s) => withIds(s, ids, on));
  const setApp = (a: AppRecord, on: boolean) => {
    setApps((s) => withIds(s, [a.id], on));
    set(a.components, on);
  };

  function box(ids: ItemId[], { id, label, disabled }: { id?: string; label?: string; disabled?: boolean }) {
    const n = ids.filter((i) => selected.has(i)).length;
    return (
      <input
        type="checkbox"
        id={id}
        aria-label={label}
        checked={n > 0 && n === ids.length}
        ref={(el) => {
          if (el) el.indeterminate = n > 0 && n < ids.length;
        }}
        disabled={disabled || ids.length === 0}
        onChange={(e) => set(ids, e.target.checked)}
      />
    );
  }

  const owner = (sid: Sid | null) => (sid ? accountName(data.users.get(sid)?.account ?? sid) : t("select.machine"));
  const appBytes = (a: AppRecord) =>
    a.components.reduce((s, id) => s + (selected.has(id) ? fileSize(data.byId.get(id)!) : 0), 0);

  function itemRow(i: Item, disabled = false) {
    const k = i.kind;
    const Icon = KIND_ICON[k.type];
    const label = data.labels.get(i.id)!;
    return (
      <>
        {box([i.id], { id: `chk-${i.id}`, disabled })}
        <Icon size={16} className="faint" aria-hidden="true" />
        <label className="row__main" htmlFor={`chk-${i.id}`}>
          <span className="row__title select__line">{k.type === "setting" ? k.name : label.split("\\").pop()}</span>
          <span className={`row__sub ${k.type === "setting" ? "" : "mono"}`} title={label}>
            {k.type === "setting" ? t(`setting.${k.kind}`) : label}
          </span>
        </label>
        {k.type === "file" && <span className="row__meta select__size">{formatBytes(k.size)}</span>}
      </>
    );
  }

  function render(row: Row) {
    if ("user" in row) {
      const u = data.users.get(row.user)!;
      const id = `chk-${u.sid}`;
      const target = targets[u.sid] ?? "";
      return (
        <>
          {box(userIds(u.sid), { id })}
          <span className="tile">
            <User size={18} strokeWidth={1.75} />
          </span>
          <label className="row__main" htmlFor={id}>
            <span className="row__title">{accountName(u.account)}</span>
            <span className="row__sub">{u.profile_dir}</span>
          </label>
          <label className="select__map">
            <span className="faint">{t("select.mapTo")}</span>
            <input
              className="input"
              value={target}
              aria-invalid={!target.trim()}
              title={t("select.mapHint")}
              onChange={(e) => setTargets((x) => ({ ...x, [u.sid]: e.target.value }))}
            />
          </label>
          <span className="row__meta select__size">{formatBytes(data.userBytes.get(u.sid) ?? 0)}</span>
        </>
      );
    }
    if ("app" in row) {
      const a = row.app;
      const on = apps.has(a.id);
      const parts = a.components.filter((id) => selected.has(id)).length;
      return (
        <>
          <input
            type="checkbox"
            aria-label={a.name}
            checked={on}
            ref={(el) => {
              if (el) el.indeterminate = on && parts < a.components.length;
            }}
            disabled={!movable(a)}
            onChange={(e) => setApp(a, e.target.checked)}
          />
          {/* Named by its visible text (WCAG 2.5.3 Label in Name); the reasons are read as its description. */}
          <button
            className="row--button select__app"
            aria-haspopup="dialog"
            aria-describedby={`why-${a.id}`}
            title={a.reasons.join("\n")}
            onClick={() => setOpenApp(a)}
          >
            <span className="tile" aria-hidden="true">
              {a.name.charAt(0)}
            </span>
            <span className="row__main">
              <span className="row__title select__line">{a.name}</span>
              <span className="row__sub">{[a.publisher, a.version].filter(Boolean).join(" · ")}</span>
            </span>
            <Tag color={a.tier} />
            <span className="row__meta select__size">{appBytes(a) ? formatBytes(appBytes(a)) : "—"}</span>
            <ChevronRight size={16} className="faint" aria-hidden="true" />
          </button>
          <span id={`why-${a.id}`} className="sr-only">
            {a.reasons.join(". ")}
          </span>
        </>
      );
    }
    if ("group" in row) {
      const g = row.group;
      const Chevron = row.expanded ? ChevronDown : ChevronRight;
      return (
        <>
          {box(
            g.items.map((i) => i.id),
            { label: g.name },
          )}
          <button
            className="row--button select__group"
            aria-expanded={row.expanded}
            onClick={() => setOpen((s) => withIds(s, [g.key], !s.has(g.key)))}
          >
            <Chevron size={16} className="faint" aria-hidden="true" />
            <span className="tile">
              {section === "files" ? (
                <FolderOpen size={18} strokeWidth={1.75} />
              ) : (
                <SlidersHorizontal size={18} strokeWidth={1.75} />
              )}
            </span>
            <span className="row__main">
              <span className="row__title select__line">{g.name}</span>
              <span className="row__sub">{owner(g.owner)}</span>
            </span>
            <span className="row__meta">
              {section === "files"
                ? t("select.fileCount", { n: formatNumber(g.files) })
                : t("select.itemCount", { n: formatNumber(g.items.length) })}
            </span>
            {section === "files" && <span className="row__meta select__size">{formatBytes(g.bytes)}</span>}
          </button>
        </>
      );
    }
    return (
      <>
        <span className="select__indent" />
        {itemRow(row.item)}
      </>
    );
  }

  const rowKey = (row: Row) =>
    "user" in row ? row.user : "app" in row ? `a${row.app.id}` : "group" in row ? row.group.key : row.item.id;

  async function next() {
    const plan = buildPlan(m, selected, apps, targets);
    const missing = plan.user_map.find((u) => !u.target_account);
    if (missing) {
      setError(t("select.targetRequired", { name: accountName(data.users.get(missing.source)!.account) }));
      setSection("users");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await call({ method: "set_plan", params: { plan } });
      step("chon", 1);
    } catch (e) {
      if (!(e instanceof IpcFailure)) throw e;
      setError(e.message);
      setBusy(false);
    }
  }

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
                <span className="sidebar__count">{formatNumber(counts[id])}</span>
              </button>
            </li>
          ))}
        </ul>
        <div className="sidebar__route">
          <span className="faint">{t("select.from")}</span> {m.source.hostname}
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
              {drives.map((d) => (
                <span key={d.letter} className={d.free === null || d.bytes > d.free ? "select__error" : "faint"}>
                  {d.free === null
                    ? t("select.noDrive", { drive: d.letter })
                    : t("select.free", { drive: d.letter, free: formatBytes(d.free) })}
                </span>
              ))}
              {target && (
                <button className="btn btn--plain" onClick={refreshTarget}>
                  {t("select.refreshFree")}
                </button>
              )}
              {error && (
                <span role="alert" className="select__error">
                  {error}
                </span>
              )}
            </p>
            <button className="btn" onClick={() => step("chon", -1)}>
              {t("common.back")}
            </button>
            <button
              className="btn btn--primary"
              disabled={busy || (selected.size === 0 && apps.size === 0)}
              onClick={next}
            >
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

        {rows.length === 0 ? (
          <p className="muted">{t("select.noResults")}</p>
        ) : (
          <VirtualList key={section} rows={rows} rowKey={rowKey} label={t(`select.section.${section}`)}>
            {render}
          </VirtualList>
        )}
      </Panel>

      <Sheet open={openApp !== null} onClose={() => setOpenApp(null)} label={openApp?.name ?? ""}>
        {openApp && (
          <>
            <div className="sheet__header">
              <span className="tile select__sheet-tile">{openApp.name.charAt(0)}</span>
              <div className="row__main">
                <h2 className="card__title">{openApp.name}</h2>
                <p className="muted">{[openApp.publisher, openApp.version].filter(Boolean).join(" · ")}</p>
              </div>
              <Tag color={openApp.tier} />
            </div>
            <div className="sheet__body">
              <h3 className="section-title">{t("select.sheet.method")}</h3>
              <p className="select__method">
                {t(`select.method.${openApp.strategy}`, { id: openApp.winget_id ?? openApp.name })}
                {openApp.reasons.map((r) => (
                  <span key={r} className="faint">
                    <br />
                    {r}
                  </span>
                ))}
              </p>
              <h3 className="section-title">{t("select.sheet.components")}</h3>
              {openApp.components.length > 0 ? (
                <ul className="list">
                  {openApp.components.map((id) => (
                    <li key={id} className="row">
                      {itemRow(data.byId.get(id)!, !apps.has(openApp.id))}
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="muted">{t("select.sheet.noComponents")}</p>
              )}
            </div>
            <div className="sheet__footer">
              <button className="btn btn--primary" onClick={() => setOpenApp(null)}>
                {t("common.done")}
              </button>
            </div>
          </>
        )}
      </Sheet>
    </>
  );
}

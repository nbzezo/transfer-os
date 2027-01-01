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
  TriangleAlert,
  User,
  Users,
  type LucideIcon,
} from "lucide-react";
import {
  call,
  expect,
  installTrees,
  IpcFailure,
  type AppRecord,
  type AppStrategy,
  type Call,
  type ConflictPolicy,
  type Item,
  type ItemId,
  type Manifest,
  type Role,
  type Sid,
  type TargetInfo,
} from "../../ipc";
import { formatBytes, formatDate, formatNumber, t } from "../../i18n";
import { go, step } from "../../nav";
import { failureText } from "../../ui/failure";
import { Panel } from "../../ui/Panel";
import { Sheet } from "../../ui/Sheet";
import { Tag } from "../../ui/Tag";
import { driveDir, machineLink, machineRole } from "../chao-mung/role";
import { applyPresync, packageManifest, packageReady, presyncConfirmed } from "../dang-nhan/package";
import { PresyncWait } from "../dang-nhan/PresyncWait";
import { scan, scanned } from "../quet/scan";
import {
  accountName,
  buildPlan,
  fileSize,
  groups,
  initial,
  itemLabel,
  keeps,
  leftBehind,
  needByDrive,
  incompleteTrees,
  lockedParts,
  optIn,
  partFlags,
  strategyChoices,
  treeRefusal,
  treesOf,
  wingetUnverified,
  withBulk,
  withIds,
  withIdsKept,
  withStrategy,
  type Group,
  type Trees,
} from "./model";
import { ExportSheet } from "./ExportSheet";
import { SendSheet } from "./SendSheet";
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

const CONFLICTS: ConflictPolicy[] = ["keep_both", "skip", "overwrite"];

/**
 * Two choosers (ADR 0011 mục 1). Old machine: what goes into the package, from its scan. New machine: what to keep
 * of the package that came, from `get_manifest`, with where each user goes. Opened straight from #/chon, it waits.
 */
export function Select() {
  const [role] = useState(machineRole);
  const [manifest, setManifest] = useState(() => (role === "source" ? scanned() : null));
  const [error, setError] = useState<string | null>(null);
  const [, setApplied] = useState(0);
  // Install trees of this manifest's apps, from src-tauri (ADR 0014 mục 8 bước 3): the choice waits for them.
  const [trees, setTrees] = useState<{ of: Manifest; trees: Trees; refused: string } | null>(null);

  useEffect(() => {
    if (!manifest || trees?.of === manifest) return;
    let live = true;
    installTrees(manifest).then(
      ({ trees, refused }) => live && setTrees({ of: manifest, trees: treesOf(trees), refused }),
      (e) => live && setError(t("select.tree.unreadable", { detail: String(e) })),
    );
    return () => {
      live = false;
    };
  }, [manifest, trees]);

  useEffect(() => {
    if (manifest) return;
    let live = true;
    (role === "source" ? scan() : packageManifest()).then(
      (m) => live && setManifest(m),
      (e) => {
        if (!(e instanceof IpcFailure)) throw e;
        if (live) setError(e.message);
      },
    );
    return () => {
      live = false;
    };
  }, [manifest, role]);

  // A pre-sync package is kept, not chosen from, until the hand-over or "Áp bản này" (ADR 0016 mục 5). Read from the
  // manifest, so a reload shows the waiting screen again and asks again.
  if (manifest && role === "target" && manifest.presync && !presyncConfirmed(manifest.package_id))
    return (
      <PresyncWait
        from={manifest.source.hostname}
        onApply={() => {
          applyPresync(manifest.package_id);
          setApplied((n) => n + 1);
        }}
      />
    );
  if (manifest && trees?.of === manifest)
    return <Chooser m={manifest} role={role} trees={trees.trees} refused={trees.refused} />;
  return (
    <Panel title={t("select.title")}>
      <p className={error ? "select__error" : "muted"} role={error ? "alert" : "status"}>
        {error ?? t("select.loading")}
      </p>
    </Panel>
  );
}

type Row = { user: Sid } | { app: AppRecord } | { group: Group; expanded: boolean } | { item: Item };

function Chooser({ m, role, trees, refused }: { m: Manifest; role: Role; trees: Trees; refused: string }) {
  const [start] = useState(() => initial(m, trees));
  const [selected, setSelected] = useState(start.selected);
  const [strategies, setStrategies] = useState(start.strategies);
  const [targets, setTargets] = useState(start.targets);
  const [onConflict, setOnConflict] = useState<ConflictPolicy>("keep_both");
  const [link] = useState(machineLink);
  const [section, setSection] = useState<Section>("apps");
  const [query, setQuery] = useState("");
  const [open, setOpen] = useState(new Set<string>());
  const [openApp, setOpenApp] = useState<AppRecord | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [exporting, setExporting] = useState(false);
  const [sending, setSending] = useState(false);
  // New machine: what `package_ready` said (null after a reload, then the labels are left out).
  const [ready] = useState(packageReady);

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

  const strategyOf = (a: AppRecord) => strategies[a.id] ?? a.strategy;
  // Parts of apps that stay behind: a user's checkbox must not pull them back in.
  const offParts = useMemo(() => leftBehind(m, strategies), [m, strategies]);
  // Guessed and sensitive parts: only their own checkbox in the app sheet ticks them.
  const optInParts = useMemo(() => optIn(m), [m]);
  const userIds = (sid: Sid) => (data.owned.get(sid) ?? []).filter((id) => !offParts.has(id));
  // Install trees of the apps moved whole (ADR 0014 mục 8 bước 3): locked ticked, and the choice waits while a
  // sensitive item of one is unticked.
  const locked = useMemo(() => lockedParts(m, strategies, trees), [m, strategies, trees]);
  const incomplete = useMemo(
    () => incompleteTrees(m, { selected, strategies }, trees),
    [m, selected, strategies, trees],
  );
  const missingOf = (a: AppRecord) => incomplete.find((x) => x.app.id === a.id)?.missing ?? [];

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
      apps: m.apps.filter((a) => keeps(strategies[a.id] ?? a.strategy)).length,
      files: n(data.files),
      settings: n(data.settings),
    };
  }, [m, data, selected, strategies]);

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

  const set = (ids: ItemId[], on: boolean) => setSelected((s) => withIdsKept(s, ids, on, locked));
  /** Data follows `selected`: an app that stops moving takes its own parts out, and back in when it moves again. */
  const setStrategy = (a: AppRecord, to: AppStrategy) => {
    const next = withStrategy(m, { selected, strategies }, a, to, trees);
    setStrategies(next.strategies);
    setSelected(next.selected);
  };
  const setApp = (a: AppRecord, on: boolean) =>
    setStrategy(a, on ? (strategyChoices(a, role).find(keeps) ?? a.strategy) : "skip");

  function box(
    ids: ItemId[],
    {
      id,
      label,
      disabled,
      describedBy,
      bulk,
    }: { id?: string; label?: string; disabled?: boolean; describedBy?: string; bulk?: boolean },
  ) {
    const n = ids.filter((i) => selected.has(i)).length;
    return (
      <input
        type="checkbox"
        id={id}
        aria-label={label}
        aria-describedby={describedBy}
        checked={n > 0 && n === ids.length}
        ref={(el) => {
          if (el) el.indeterminate = n > 0 && n < ids.length;
        }}
        disabled={disabled || ids.length === 0 || ids.every((i) => locked.has(i))}
        onChange={(e) =>
          bulk ? setSelected((s) => withBulk(s, ids, e.target.checked, optInParts, locked)) : set(ids, e.target.checked)
        }
      />
    );
  }

  const owner = (sid: Sid | null) => (sid ? accountName(data.users.get(sid)?.account ?? sid) : t("select.machine"));
  const appBytes = (a: AppRecord) =>
    a.components.reduce((s, id) => s + (selected.has(id) ? fileSize(data.byId.get(id)!) : 0), 0);

  function itemRow(i: Item, describedBy?: string) {
    const k = i.kind;
    const Icon = KIND_ICON[k.type];
    const label = data.labels.get(i.id)!;
    return (
      <>
        {box([i.id], { id: `chk-${i.id}`, describedBy })}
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
          {box(userIds(u.sid), { id, bulk: true })}
          <span className="tile">
            <User size={18} strokeWidth={1.75} />
          </span>
          <label className="row__main" htmlFor={id}>
            <span className="row__title">{accountName(u.account)}</span>
            <span className="row__sub">{u.profile_dir}</span>
          </label>
          {role === "target" && (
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
          )}
          <span className="row__meta select__size">{formatBytes(data.userBytes.get(u.sid) ?? 0)}</span>
        </>
      );
    }
    if ("app" in row) {
      const a = row.app;
      const on = keeps(strategyOf(a));
      const parts = a.components.filter((id) => selected.has(id)).length;
      const missing = missingOf(a).length;
      return (
        <>
          <input
            type="checkbox"
            aria-label={a.name}
            checked={on}
            ref={(el) => {
              if (el) el.indeterminate = on && parts < a.components.length;
            }}
            disabled={!strategyChoices(a, role).some(keeps)}
            onChange={(e) => setApp(a, e.target.checked)}
          />
          {/* Named by its visible text (WCAG 2.5.3 Label in Name); the reasons are read as its description. */}
          <button
            className="row--button select__app"
            aria-haspopup="dialog"
            aria-describedby={missing ? `tree-${a.id} why-${a.id}` : `why-${a.id}`}
            title={a.reasons.join("\n")}
            onClick={() => setOpenApp(a)}
          >
            <span className="tile" aria-hidden="true">
              {a.name.charAt(0)}
            </span>
            <span className="row__main">
              <span className="row__title select__line">{a.name}</span>
              <span className="row__sub">{[a.publisher, a.version].filter(Boolean).join(" · ")}</span>
              {missing > 0 && (
                <span id={`tree-${a.id}`} className="row__sub select__error">
                  {t("select.tree.appRow", { n: formatNumber(missing) })}
                </span>
              )}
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

  /** The agent's answer: an install-tree refusal of `narrowed` in our words, naming the app; the rest as before. */
  const refusalText = (e: IpcFailure, where?: Parameters<typeof failureText>[2]) => {
    const app = treeRefusal(e.message, refused);
    return app ? t("select.tree.refused", { app }) : failureText(e, e.message, where);
  };

  const rowKey = (row: Row) =>
    "user" in row ? row.user : "app" in row ? `a${row.app.id}` : "group" in row ? row.group.key : row.item.id;

  async function next() {
    if (incomplete.length) return; // the button is off; `buildPlan` would refuse too
    const plan = buildPlan(m, role, { selected, strategies, targets, onConflict }, trees);
    const missing = plan.user_map.find((u) => !u.target_account);
    if (missing) {
      setError(t("select.targetRequired", { name: accountName(data.users.get(missing.source)!.account) }));
      setSection("users");
      return;
    }
    // The package kind and password are asked first, for the drive and the network alike (ADR 0015 mục 7, ADR 0016
    // mục 5–7). Over the network the new machine's pre-sync packages are read again for the hand-over choice.
    if (role === "source") {
      setError(null);
      if (link === "drive") setExporting(true);
      else {
        refreshTarget();
        setSending(true);
      }
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await call({ method: "set_plan", params: { plan } });
      step("chon", 1);
    } catch (e) {
      if (!(e instanceof IpcFailure)) throw e;
      setError(refusalText(e));
      setBusy(false);
    }
  }

  /**
   * Old machine: this choice, then the package written to the drive (`export_to`) or packed and sent to the paired
   * new machine (`start`, ADR 0011 mục 1, 3) as the sheet says.
   */
  async function packAndGo(c: Extract<Call, { method: "export_to" | "start" }>) {
    try {
      await call({
        method: "set_plan",
        params: { plan: buildPlan(m, role, { selected, strategies, targets, onConflict }, trees) },
      });
      await call(c);
      go("dang-gui");
      return null;
    } catch (e) {
      if (!(e instanceof IpcFailure)) throw e;
      // A hand-over to the drive: the agent's password and base errors are about the pre-sync folder.
      const handover = c.method === "export_to" && c.params.base_dir != null;
      return refusalText(e, handover ? "drive-export" : "network");
    }
  }

  // Hand-over package: from the manifest, so it shows after a reload too. The day only while the new machine still
  // lists its pre-sync (`BaseRef` has none).
  const base = role === "target" ? m.base?.package_id : undefined;
  const baseDate = base && target?.base_candidates?.find((b) => b.package_id === base)?.created_unix;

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
          <span className="faint">{t("select.from")}</span> {role === "target" ? m.source.hostname : t("select.thisPc")}
          <br />
          <span className="faint">{t("select.to")}</span>{" "}
          {role === "target" ? t("select.thisPc") : link === "drive" ? t("select.drive") : t("select.newPc")}
        </div>
        {role === "target" && (ready || base) && (
          <p className="sidebar__package" data-encrypted={ready ? ready.encrypted === true : undefined}>
            {ready && <strong>{t(ready.encrypted ? "package.encrypted" : "package.plain")}</strong>}
            {ready && <span>{t(ready.encrypted ? "package.encryptedHint" : "package.plainHint")}</span>}
            {base && (
              <span>
                {baseDate ? t("package.handover", { date: formatDate(baseDate) }) : t("package.handoverNoDate")}
              </span>
            )}
          </p>
        )}
        {role === "target" && (
          <label className="sidebar__conflict">
            <span className="faint">{t("select.conflict")}</span>
            <select
              className="input"
              value={onConflict}
              onChange={(e) => setOnConflict(e.target.value as ConflictPolicy)}
            >
              {CONFLICTS.map((c) => (
                <option key={c} value={c}>
                  {t(`select.conflictPolicy.${c}`)}
                </option>
              ))}
            </select>
          </label>
        )}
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
              {incomplete.length > 0 && (
                <span id="select-tree" role="status" className="select__error">
                  {t("select.tree.blocked", { apps: incomplete.map((x) => x.app.name).join(", ") })}
                </span>
              )}
            </p>
            {role === "source" && (
              <button className="btn" onClick={() => step("chon", -1)}>
                {t("common.back")}
              </button>
            )}
            <button
              className="btn btn--primary"
              disabled={busy || (selected.size === 0 && counts.apps === 0) || incomplete.length > 0}
              aria-describedby={incomplete.length > 0 ? "select-tree" : undefined}
              onClick={next}
            >
              {role === "target" ? t("common.continue") : link === "drive" ? t("select.export") : t("select.send")}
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

      {role === "source" && link === "drive" && (
        <ExportSheet open={exporting} dir={driveDir()} onClose={() => setExporting(false)} onExport={packAndGo} />
      )}
      {role === "source" && link === "network" && (
        <SendSheet
          open={sending}
          candidates={target?.base_candidates ?? []}
          onClose={() => setSending(false)}
          onSend={packAndGo}
        />
      )}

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
              {strategyChoices(openApp, role).length > 1 && (
                <fieldset className="select__strategies">
                  <legend className="sr-only">{t("select.sheet.method")}</legend>
                  {strategyChoices(openApp, role).map((s) => (
                    <label key={s} className="select__strategy">
                      <input
                        type="radio"
                        name={`strategy-${openApp.id}`}
                        checked={strategyOf(openApp) === s}
                        onChange={() => setStrategy(openApp, s)}
                      />
                      {t(`select.strategy.${s}`)}
                    </label>
                  ))}
                </fieldset>
              )}
              <p className="select__method">
                {t(`select.method.${strategyOf(openApp)}`, { id: openApp.winget_id ?? openApp.name })}
              </p>
              {openApp.winget_id && (
                <p className="select__winget">
                  <span className="faint">{t("select.sheet.wingetId")}</span>{" "}
                  <span className="mono">{openApp.winget_id}</span>
                  {wingetUnverified(openApp) && (
                    <span className="badge badge--warn" title={t("select.sheet.unverifiedHint")}>
                      {t("select.sheet.unverified")}
                      <span className="sr-only">: {t("select.sheet.unverifiedHint")}</span>
                    </span>
                  )}
                </p>
              )}
              {openApp.reasons.length > 0 && (
                <>
                  <h3 className="section-title">{t("select.sheet.reasons")}</h3>
                  <ul className="select__lines">
                    {openApp.reasons.map((r, i) => (
                      <li key={i}>{r}</li>
                    ))}
                  </ul>
                </>
              )}
              {(openApp.notes ?? []).length > 0 && (
                <>
                  <h3 className="section-title">{t("select.sheet.notes")}</h3>
                  <ul className="select__lines">
                    {openApp.notes!.map((n, i) => (
                      <li key={i}>{n}</li>
                    ))}
                  </ul>
                </>
              )}
              <h3 className="section-title">{t("select.sheet.components")}</h3>
              {openApp.components.length > 0 ? (
                <ul className="list">
                  {openApp.components.map((id) => {
                    const f = partFlags(openApp, id);
                    const guess = `guess-${openApp.id}-${id}`;
                    const warn = `warn-${openApp.id}-${id}`;
                    const lock = `lock-${openApp.id}-${id}`;
                    const inTree = strategyOf(openApp) === "copy_whole" && !!trees.get(openApp.id)?.items.includes(id);
                    const about = [f.guessed && guess, f.sensitive && warn, inTree && lock].filter(Boolean).join(" ");
                    return (
                      <li key={id} className="row select__part">
                        {itemRow(data.byId.get(id)!, about || undefined)}
                        {f.guessed && (
                          <span id={guess} className="badge" title={t("select.sheet.guessedHint")}>
                            {t("select.sheet.guessed")}
                            <span className="sr-only">: {t("select.sheet.guessedHint")}</span>
                          </span>
                        )}
                        {f.sensitive && (
                          <p id={warn} className="select__warn">
                            <TriangleAlert size={14} aria-hidden="true" />
                            {t("select.sheet.sensitive")}
                          </p>
                        )}
                        {inTree && (
                          <p id={lock} className={f.sensitive ? "select__warn" : "faint"}>
                            {t(f.sensitive ? "select.sheet.treeSensitive" : "select.sheet.treeLocked")}
                          </p>
                        )}
                      </li>
                    );
                  })}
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

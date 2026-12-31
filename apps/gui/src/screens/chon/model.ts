// Chọn screen data from a Manifest: groups, labels, defaults and the Plan. No React or JSON imports, so Node tests run it.
import type {
  AppId,
  AppRecord,
  AppStrategy,
  ConflictPolicy,
  Item,
  ItemId,
  LogicalPath,
  Manifest,
  PathRoot,
  Plan,
  Role,
  Sid,
  TargetInfo,
  UserProfile,
} from "../../ipc/types";

export type Group = { key: string; name: string; owner: Sid | null; items: Item[]; bytes: number; files: number };

export const fileSize = (i: Item) => (i.kind.type === "file" ? i.kind.size : 0);

/** The app can be moved by the tool (not "do it by hand", not skipped by the scanner). */
export const movable = (a: AppRecord) => a.strategy !== "manual_only" && a.strategy !== "skip";

/** "MAY\\lan" → "lan": default account on the new machine. */
export const accountName = (account: string) => account.split("\\").pop() ?? account;

/** Items outside any app, grouped by `Item.group` and owner in manifest order; settings apart from files. */
export function groups(m: Manifest) {
  const inApp = new Set(m.apps.flatMap((a) => a.components));
  const out = { files: new Map<string, Group>(), settings: new Map<string, Group>() };
  for (const i of m.items) {
    if (inApp.has(i.id)) continue;
    const section = i.kind.type === "setting" ? "settings" : "files";
    const owner = i.owner ?? null;
    const key = `${section}|${owner ?? ""}|${i.group}`;
    let g = out[section].get(key);
    if (!g) out[section].set(key, (g = { key, name: i.group, owner, items: [], bytes: 0, files: 0 }));
    g.items.push(i);
    g.bytes += fileSize(i);
    if (i.kind.type === "file") g.files++;
  }
  return { files: [...out.files.values()], settings: [...out.settings.values()] };
}

const ROOTS = {
  program_files: "%ProgramFiles%",
  program_files_x86: "%ProgramFiles(x86)%",
  program_data: "%ProgramData%",
} as const;

/** Path as the user knew it on the old machine. */
export function pathText(p: LogicalPath, users: UserProfile[]) {
  const r = p.root;
  const base =
    r.kind === "profile"
      ? (users.find((u) => u.sid === r.value)?.profile_dir ?? r.value)
      : r.kind === "drive"
        ? `${r.value}:`
        : ROOTS[r.kind];
  return p.rel ? `${base}\\${p.rel}` : base;
}

/** Full path, registry key or setting name. */
export function itemLabel(i: Item, users: UserProfile[]) {
  const k = i.kind;
  switch (k.type) {
    case "file":
    case "directory":
      return pathText(k.path, users);
    case "registry_key":
      return `${k.hive.kind === "local_machine" ? "HKLM" : "HKCU"}\\${k.key}`;
    case "setting":
      return k.name;
  }
}

/** Strategies that move data (the others leave the app behind). */
export const keeps = (s: AppStrategy) => s === "reinstall" || s === "copy_whole";

/**
 * How the new machine may move an app the package records as `a.strategy` (ADR 0011 mục 1): only trimming, and
 * `copy_whole` may become a reinstall when the app has a winget id. The old machine offers the recorded one or skip.
 */
export function strategyChoices(a: AppRecord, role: Role): AppStrategy[] {
  if (role === "source" || a.strategy === "skip") return movable(a) ? [a.strategy, "skip"] : [a.strategy];
  switch (a.strategy) {
    case "copy_whole":
      return ["copy_whole", ...(a.winget_id ? (["reinstall"] as const) : []), "manual_only", "skip"];
    case "reinstall":
      return ["reinstall", "manual_only", "skip"];
    case "manual_only":
      return ["manual_only", "skip"];
  }
}

/**
 * App parts the user must tick on purpose (ADR 0013 mục 1): guessed by a heuristic, or marked sensitive by a rule
 * (keys, tokens). Never ticked by a default or by a bulk control; old packages without the fields have none.
 */
export function optIn(m: Manifest) {
  return new Set(m.apps.flatMap((a) => [...(a.guessed ?? []), ...(a.sensitive ?? [])]));
}

/** What the sheet shows next to one part of `a`. */
export const partFlags = (a: AppRecord, id: ItemId) => ({
  guessed: (a.guessed ?? []).includes(id),
  sensitive: (a.sensitive ?? []).includes(id),
});

/**
 * Planner proposes a reinstall only from this confidence on (ADR 0013 mục 1). Copied by hand from `WINGET_CONFIDENT`
 * in crates/tos-model/src/manifest.rs: keep the two equal until the schema carries the constant.
 */
export const WINGET_CONFIDENT = 80;

/**
 * A winget id found with no recorded match, a weak one or a fuzzy one: shown with "chưa xác minh" (ADR 0013 mục 4.3).
 * Same test as `winget_confident` in tos-apps classify.rs, negated.
 */
export const wingetUnverified = (a: AppRecord) =>
  !!a.winget_id &&
  (!a.winget_match ||
    a.winget_match.how === "fuzzy" ||
    a.winget_match.confidence < WINGET_CONFIDENT ||
    a.winget_match.confidence > 100);

/**
 * Items under each app's install folder (`AppTree` from src-tauri, ADR 0014 mục 8 bước 3). An app moved whole
 * (`copy_whole`) must carry all of them: the old machine refuses to export otherwise (`Manifest::narrowed`), and the
 * new one stops before the app's services, tasks and shortcuts.
 */
export type Tree = { items: ItemId[]; parents: [ItemId, ItemId[]][] };
export type Trees = Map<AppId, Tree>;
export const NO_TREES: Trees = new Map();
export const treesOf = (list: { app: AppId; items: ItemId[]; parents: [ItemId, ItemId[]][] }[]): Trees =>
  new Map(list.map((t) => [t.app, { items: t.items, parents: t.parents }]));
const treeItems = (trees: Trees, a: AppId) => trees.get(a)?.items ?? [];

/** Tree items of the apps moved whole (`strategies`): what no other app's move may take out. */
const movedTrees = (m: Manifest, strategies: Record<AppId, AppStrategy>, trees: Trees) =>
  new Set(m.apps.filter((a) => copiedWhole(a, strategies)).flatMap((a) => treeItems(trees, a.id)));

const sensitiveParts = (m: Manifest) => new Set(m.apps.flatMap((a) => a.sensitive ?? []));
const copiedWhole = (a: AppRecord, strategies: Record<AppId, AppStrategy>) =>
  (strategies[a.id] ?? a.strategy) === "copy_whole";

/**
 * Items the user cannot untick: the install trees of the apps moved whole, guessed parts included (the tree is not
 * a guess). Sensitive items stay out: they are never ticked for the user, so `incompleteTrees` holds the export
 * until they are ticked by hand or the app is moved another way (ADR 0013 mục 1).
 */
export function lockedParts(m: Manifest, strategies: Record<AppId, AppStrategy>, trees: Trees) {
  const sensitive = sensitiveParts(m);
  return new Set(m.apps.filter((a) => copiedWhole(a, strategies)).flatMap((a) => treeParts(a, trees, sensitive)));
}

const treeParts = (a: AppRecord, trees: Trees, sensitive: Set<ItemId>) =>
  treeItems(trees, a.id).filter((id) => !sensitive.has(id));

/**
 * Apps moved whole with part of their install tree not kept, and those items, in manifest order. Kept as
 * `narrowed` keeps: ticked, or a folder above a ticked item of the tree (a sensitive folder is kept by a ticked
 * child).
 */
export function incompleteTrees(
  m: Manifest,
  { selected, strategies }: Pick<Choice, "selected" | "strategies">,
  trees: Trees,
) {
  return m.apps
    .filter((a) => copiedWhole(a, strategies))
    .map((app) => {
      const tree = trees.get(app.id) ?? { items: [], parents: [] };
      const kept = new Set(tree.items.filter((id) => selected.has(id)));
      for (const [id, ups] of tree.parents) if (selected.has(id)) for (const up of ups) kept.add(up);
      return { app, missing: tree.items.filter((id) => !kept.has(id)) };
    })
    .filter((t) => t.missing.length > 0);
}

/** Copy of `set` with `ids` added (`on`) or removed, except that the locked ones are never removed. */
export const withIdsKept = <T>(set: Set<T>, ids: T[], on: boolean, locked: Set<T>) =>
  withIds(set, on ? ids : ids.filter((id) => !locked.has(id)), on);

/**
 * Default choice: everything, except the parts of apps that will not be moved and the opt-in parts; the install
 * trees of the apps moved whole are ticked whole, except their sensitive items.
 */
export function initial(m: Manifest, trees: Trees = NO_TREES) {
  const strategies = Object.fromEntries(m.apps.map((a) => [a.id, a.strategy])) as Record<AppId, AppStrategy>;
  const behind = leftBehind(m, strategies);
  const off = optIn(m);
  const locked = lockedParts(m, strategies, trees);
  return {
    selected: new Set(m.items.map((i) => i.id).filter((id) => locked.has(id) || (!behind.has(id) && !off.has(id)))),
    strategies,
    targets: Object.fromEntries(m.users.map((u) => [u.sid, accountName(u.account)])) as Record<Sid, string>,
  };
}

/**
 * Components of apps that stay behind (skip, by hand) and of no app that moves. Data follows `selected`, so
 * these are unticked for the user when the app stops moving, and can be ticked again (ADR 0011 mục 1).
 */
export function leftBehind(m: Manifest, strategies: Record<AppId, AppStrategy>) {
  const moved = new Set(m.apps.filter((a) => keeps(strategies[a.id] ?? a.strategy)).flatMap((a) => a.components));
  return new Set(
    m.apps
      .filter((a) => !keeps(strategies[a.id] ?? a.strategy))
      .flatMap((a) => a.components.filter((id) => !moved.has(id))),
  );
}

/** Copy of `set` with `ids` added (`on`) or removed. */
export function withIds<T>(set: Set<T>, ids: T[], on: boolean) {
  const s = new Set(set);
  for (const id of ids) {
    if (on) s.add(id);
    else s.delete(id);
  }
  return s;
}

/**
 * Move `a` by `to`. Data follows `selected`: an app that stops moving takes out the parts no moving app shares, and
 * puts them back when it moves again, except the opt-in parts (ADR 0011 mục 1, ADR 0013 mục 1). Moved whole again,
 * its install tree is ticked back, except the sensitive items.
 */
export function withStrategy(
  m: Manifest,
  { selected, strategies }: Pick<Choice, "selected" | "strategies">,
  a: AppRecord,
  to: AppStrategy,
  trees: Trees = NO_TREES,
) {
  const next = { ...strategies, [a.id]: to };
  let s = selected;
  if (keeps(to) && !keeps(strategies[a.id] ?? a.strategy)) {
    const off = optIn(m);
    s = withIds(
      s,
      a.components.filter((id) => !off.has(id)),
      true,
    );
  }
  if (!keeps(to)) {
    // The install tree of an app moved whole stays as it is, sensitive items ticked by hand included, even when
    // the parts are also this app's (ADR 0014 mục 8 bước 3).
    const behind = leftBehind(m, next);
    const kept = movedTrees(m, next, trees);
    s = withIds(
      s,
      a.components.filter((id) => behind.has(id) && !kept.has(id)),
      false,
    );
  }
  if (to === "copy_whole") s = withIds(s, treeParts(a, trees, sensitiveParts(m)), true);
  // Whatever moved, the locked parts are ticked.
  s = withIds(s, [...lockedParts(m, next, trees)], true);
  return { selected: s, strategies: next };
}

/**
 * A bulk checkbox (a user's items): ticking it leaves the opt-in parts alone, unticking takes everything out but
 * the locked parts (`lockedParts`).
 */
export const withBulk = <T>(set: Set<T>, ids: T[], on: boolean, off: Set<T>, locked: Set<T> = new Set()) =>
  withIdsKept(set, on ? ids.filter((id) => !off.has(id)) : ids, on, locked);

/** Users the selected items belong to: owner, or the profile their path sits in. */
export function usersOf(m: Manifest, selected: Set<ItemId>) {
  const sids = new Set<Sid>();
  for (const i of m.items) {
    if (!selected.has(i.id)) continue;
    if (i.owner) sids.add(i.owner);
    const k = i.kind;
    if ((k.type === "file" || k.type === "directory") && k.path.root.kind === "profile") sids.add(k.path.root.value);
  }
  return sids;
}

/**
 * Plan for `set_plan` (ADR 0011 mục 1). Old machine: what goes into the package, no user map. New machine: what
 * to keep of it, how to move each app, where each user goes and what to do with files already there.
 */
export function buildPlan(
  m: Manifest,
  role: Role,
  { selected, strategies, targets, onConflict = "keep_both" }: Choice,
  trees: Trees = NO_TREES,
): Plan {
  const incomplete = incompleteTrees(m, { selected, strategies }, trees);
  if (incomplete.length) throw new TreeIncomplete(incomplete.map((t) => t.app.name));
  const users = role === "target" ? usersOf(m, selected) : new Set<Sid>();
  return {
    package_id: m.package_id,
    selected: m.items.filter((i) => selected.has(i.id)).map((i) => i.id),
    apps: m.apps.map((a) => ({ app: a.id, strategy: strategies[a.id] ?? a.strategy })),
    user_map: m.users
      .filter((u) => users.has(u.sid))
      .map((u) => ({ source: u.sid, target_account: (targets[u.sid] ?? "").trim() })),
    on_conflict: onConflict,
  };
}

/** `buildPlan` with an app moved whole whose install tree is not all ticked: a screen bug, never sent. */
export class TreeIncomplete extends Error {
  readonly apps: string[];
  constructor(apps: string[]) {
    super(`install tree not all selected: ${apps.join(", ")}`);
    this.apps = apps;
  }
}

/** How `set_plan` wraps a refusal of `Manifest::narrowed` (tos-agent). */
const PLAN_REFUSED = "Lựa chọn không hợp lệ: ";

/**
 * The app named by the agent's install-tree refusal (ADR 0014 mục 8 bước 3), or `null` for any other message.
 * `refused`: `INSTALL_TREE_REFUSED` of tos-model, from `install_trees_of`; `narrowed` writes "<app>: <refused>; …".
 */
export function treeRefusal(message: string, refused: string) {
  const end = refused ? message.lastIndexOf(`: ${refused}`) : -1;
  if (end < 0) return null;
  const start = message.startsWith(PLAN_REFUSED) ? PLAN_REFUSED.length : 0;
  return message.slice(start, end).trim() || null;
}

export type Choice = {
  selected: Set<ItemId>;
  strategies: Record<AppId, AppStrategy>;
  targets: Record<Sid, string>;
  onConflict?: ConflictPolicy;
};

/**
 * Bytes the selected files need on each drive of the new machine, with that drive's free space (`null`: no such
 * drive there). An estimate for ticking items (ADR 0009 mục 3); the verdict is `low_space` on Kiểm tra trước.
 */
export function needByDrive(m: Manifest, selected: Set<ItemId>, info: TargetInfo) {
  const drive = (r: PathRoot) =>
    r.kind === "profile" ? info.profiles_drive : r.kind === "drive" ? r.value.toUpperCase() : info[`${r.kind}_drive`];
  const need = new Map<string, number>();
  for (const i of m.items) {
    if (!selected.has(i.id) || i.kind.type !== "file") continue;
    const d = drive(i.kind.path.root);
    need.set(d, (need.get(d) ?? 0) + i.kind.size);
  }
  return [...need].map(([letter, bytes]) => ({
    letter,
    bytes,
    free: info.drives.find((x) => x.letter === letter)?.free_bytes ?? null,
  }));
}

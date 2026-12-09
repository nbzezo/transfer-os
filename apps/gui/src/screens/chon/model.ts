// Chọn screen data from a Manifest: groups, labels, defaults and the Plan. No React or JSON imports, so Node tests run it.
import type {
  AppId,
  AppRecord,
  Item,
  ItemId,
  LogicalPath,
  Manifest,
  PathRoot,
  Plan,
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

/** Default choice: everything, except the parts of apps that will not be moved. */
export function initial(m: Manifest) {
  const off = new Set(m.apps.filter((a) => !movable(a)).flatMap((a) => a.components));
  return {
    selected: new Set(m.items.map((i) => i.id).filter((id) => !off.has(id))),
    apps: new Set(m.apps.filter(movable).map((a) => a.id)),
    targets: Object.fromEntries(m.users.map((u) => [u.sid, accountName(u.account)])) as Record<Sid, string>,
  };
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

/** Plan for `set_plan`: users are mapped only if they own something selected. */
export function buildPlan(m: Manifest, selected: Set<ItemId>, apps: Set<AppId>, targets: Record<Sid, string>): Plan {
  const owners = new Set(m.items.flatMap((i) => (i.owner && selected.has(i.id) ? [i.owner] : [])));
  return {
    package_id: m.package_id,
    selected: m.items.filter((i) => selected.has(i.id)).map((i) => i.id),
    apps: m.apps.map((a) => ({
      app: a.id,
      strategy: movable(a) ? (apps.has(a.id) ? a.strategy : "skip") : a.strategy,
    })),
    user_map: m.users
      .filter((u) => owners.has(u.sid))
      .map((u) => ({ source: u.sid, target_account: (targets[u.sid] ?? "").trim() })),
    // Never overwrite what is already on the new machine.
    on_conflict: "keep_both",
  };
}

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

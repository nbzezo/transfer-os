// The package that arrived on the new machine (ADR 0011 mục 2), shared by Đang nhận, Chọn and Đang chuyển.
// Screen state, not contract, so it lives here and not in src/ipc. Listens from app start: `package_ready` can
// come before any screen that wants it is shown (a drive import answers, then announces the package).
import { t } from "../../i18n";
import { call, expect, IpcFailure, onEvent, type Event, type Manifest } from "../../ipc";
import { setUiState, uiState } from "../../uiState.ts";

type Ready = Extract<Event, { event: "package_ready" }>["data"];

// Only the id survives a reload (src/uiState.ts, kept by src-tauri). The manifest stays in page memory: it can
// carry Wi-Fi keys and registry values, so it is never kept anywhere else (ADR 0008, ADR 0011 mục 5).

let ready: Ready | null = null;
let manifest: Promise<Manifest> | null = null;
/**
 * Pre-sync packages the user chose to apply anyway with "Áp bản này" (ADR 0016 mục 5). Page memory only: after a
 * reload the user confirms again, which is the safe way round.
 */
const presyncApplied = new Set<string>();
const listeners = new Set<() => void>();
/**
 * Encrypted package received over the network and not opened yet (`package_locked`, ADR 0015 mục 7, ADR 0016 mục 5).
 * Page memory: after a reload `list_received` shows it again.
 */
let locked: string | null = null;
const lockListeners = new Set<() => void>();
/** Packages opened in this page; with the open package (`packageId`), what `list_received` no longer offers. */
const openedHere = new Set<string>();
/** Packages whose third wrong password the agent refused (`invalid_state`): their "Mở gói" stays off. */
const lockedOut = new Set<string>();

onEvent((e) => {
  if (e.event === "package_locked") {
    locked = e.data.package_id;
    lockListeners.forEach((l) => l());
    return;
  }
  if (e.event !== "package_ready") return;
  // A new package replaces the one before (another drive import before start, ADR 0011 mục 2).
  ready = e.data;
  manifest = null;
  openedHere.add(e.data.package_id);
  setUiState({ package: e.data.package_id });
  if (locked !== null) {
    locked = null;
    lockListeners.forEach((l) => l());
  }
  listeners.forEach((l) => l());
});

/** Id of the encrypted package that just came over the network and waits for "Mở gói"; `null` if none. */
export const lockedPackage = () => locked;

/** Call `l` when a locked package comes, or stops waiting (it was opened). */
export function onLocked(l: () => void) {
  lockListeners.add(l);
  return () => void lockListeners.delete(l);
}

/** Package `id` was opened on this machine in this session (also the open package after a reload). */
export const openedInSession = (id: string) => openedHere.has(id) || packageId() === id;

/** The agent refused package `id` after three wrong passwords: no more tries in this page. */
export const isLockedOut = (id: string) => lockedOut.has(id);
export const lockOut = (id: string) => void lockedOut.add(id);

/** Id of the package this machine has open, if any (also after a reload). */
export const packageId = () => ready?.package_id ?? uiState().package ?? null;

/** Summary from `package_ready`; `null` before it, and after a reload. */
export const packageReady = () => ready;

/** The user confirmed "Áp bản này" for pre-sync package `id` in this page. */
export const presyncConfirmed = (id: string) => presyncApplied.has(id);

/** Apply pre-sync package `id` after all (no hand-over day, e.g. the old machine broke). */
export function applyPresync(id: string) {
  presyncApplied.add(id);
}

/** Call `l` when a package is announced. */
export function onPackage(l: () => void) {
  listeners.add(l);
  return () => void listeners.delete(l);
}

/**
 * Manifest of the open package, from the agent (`get_manifest`), fetched once per package. Rejects with the
 * agent's `invalid_state` when there is no package, or another one replaced it.
 */
export function packageManifest(): Promise<Manifest> {
  const id = packageId();
  if (!id) return Promise.reject(new IpcFailure({ code: "invalid_state", message: t("receive.noPackage") }));
  if (!manifest) {
    const p = call({ method: "get_manifest", params: { package_id: id } }).then((r) => expect(r, "manifest"));
    p.catch(() => {
      if (manifest === p) manifest = null;
    });
    manifest = p;
  }
  return manifest;
}

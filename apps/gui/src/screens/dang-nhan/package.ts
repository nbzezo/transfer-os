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
/** The user chose "Áp bản này" for the pre-sync package that is open (ADR 0016 mục 5). */
let presyncApplied = false;
const listeners = new Set<() => void>();

onEvent((e) => {
  if (e.event !== "package_ready") return;
  // A new package replaces the one before (another drive import before start, ADR 0011 mục 2).
  ready = e.data;
  manifest = null;
  presyncApplied = false;
  setUiState({ package: e.data.package_id });
  listeners.forEach((l) => l());
});

/** Id of the package this machine has open, if any (also after a reload). */
export const packageId = () => ready?.package_id ?? uiState().package ?? null;

/** Summary from `package_ready`; `null` before it, and after a reload. */
export const packageReady = () => ready;

/**
 * A pre-sync package came (ADR 0016 mục 5): this machine keeps it and waits for the hand-over, so Đang nhận shows
 * the waiting screen instead of going on to Chọn, until the user applies it anyway. Page memory only: after a
 * reload `package_ready` is gone and the flow goes on as for any open package.
 */
export const waitsForHandover = () => ready?.presync === true && !presyncApplied;

/** Apply the pre-sync package after all (no hand-over day, e.g. the old machine broke). */
export function applyPresync() {
  presyncApplied = true;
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

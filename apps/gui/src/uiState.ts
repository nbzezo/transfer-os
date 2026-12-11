// Screen state that survives a webview reload (ADR 0011 mục 2) without browser storage (ADR 0018 mục 1): the
// copy here is read synchronously by screens; the store behind it is the src-tauri process (or the mock's
// stand-in in the browser). main.tsx loads it before the first render.
import type { UiState, UiStateStore } from "./ipc/core.ts";

let state: UiState = {};
let store: UiStateStore | null = null;

/** Read the state kept across reloads; on failure start empty (screens show their own "nothing yet" errors). */
export async function initUiState(s: UiStateStore) {
  store = s;
  try {
    state = await s.get();
  } catch {
    state = {};
  }
}

export const uiState = (): Readonly<UiState> => state;

/** Change some fields (`undefined` clears one) and hand the whole state to the store. */
export function setUiState(patch: Partial<UiState>) {
  const next: UiState = { ...state, ...patch };
  for (const k of Object.keys(next) as (keyof UiState)[]) if (next[k] === undefined) delete next[k];
  state = next;
  void store?.set(next).catch(() => {});
}

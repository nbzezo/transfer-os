// GUI ↔ agent calls (contract: crates/tos-ipc, ADR 0001). Screens use only this module, never the backend directly.
import { useEffect, useRef } from "react";
import type { Event, Reply } from "./types";
import type { Backend, Call, UiStateStore } from "./core.ts";
import { mockBackend, mockUiState } from "./mock.ts";
import { tauriBackend, tauriUiState } from "./tauri.ts";

export type * from "./types";

export * from "./core.ts";

// The real agent inside Tauri; the mock in the browser (`npm run dev`, Playwright) and in `tauri dev` when
// VITE_TOS_BACKEND=mock, so the UI can be worked on without UAC. Decided when building: `tauri build` and
// `tauri dev` set TAURI_ENV_PLATFORM for `npm run build`/`npm run dev` (vite.config.ts exposes it), so a Tauri
// build without VITE_TOS_BACKEND=mock leaves the mock (and its browser storage) out of the bundle.
const useMock = !import.meta.env.TAURI_ENV_PLATFORM || import.meta.env.VITE_TOS_BACKEND === "mock";
const mock = useMock ? mockBackend() : null;
const backend: Backend = mock ?? tauriBackend();
/** Where `src/uiState.ts` keeps screen state: src-tauri, or the mock's stand-in. */
export const uiStateStore: UiStateStore = useMock ? mockUiState() : tauriUiState();
// Dev only: tests push agent events (unpaired, warning) and change the sample machine through this.
if (mock && import.meta.env.DEV) Object.assign(globalThis, { __tosMock: mock });

export const call = (c: Call) => backend.call(c);
export const onEvent = (listener: (e: Event) => void) => backend.onEvent(listener);

/** Value of a reply of the expected type; anything else is a contract bug, so it throws. */
export function expect<T extends Reply["type"]>(
  reply: Reply,
  type: T,
): Extract<Reply, { type: T }> extends { value: infer V } ? V : undefined {
  if (reply.type !== type) throw new Error(`IPC: expected ${type}, got ${reply.type}`);
  return (reply as { value?: unknown }).value as never;
}

/** Subscribe a component to agent events; the latest `listener` is always used. */
export function useIpcEvent(listener: (e: Event) => void) {
  const ref = useRef(listener);
  ref.current = listener;
  useEffect(() => onEvent((e) => ref.current(e)), []);
}

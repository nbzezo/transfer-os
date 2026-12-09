// GUI ↔ agent calls (contract: crates/tos-ipc, ADR 0001). Screens use only this module, never the backend directly.
import { useEffect, useRef } from "react";
import type { Event, Reply } from "./types";
import type { Backend, Call } from "./core.ts";
import { isTauri } from "@tauri-apps/api/core";
import { mockBackend } from "./mock.ts";
import { tauriBackend } from "./tauri.ts";

export type * from "./types";

export * from "./core.ts";

// The real agent inside Tauri; the mock in the browser (`npm run dev`, Playwright) and in `tauri dev` when
// VITE_TOS_BACKEND=mock, so the UI can be worked on without UAC.
const real = isTauri() && import.meta.env.VITE_TOS_BACKEND !== "mock";
const mock = real ? null : mockBackend();
const backend: Backend = mock ?? tauriBackend();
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

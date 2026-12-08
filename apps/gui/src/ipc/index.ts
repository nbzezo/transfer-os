// GUI ↔ agent calls (contract: crates/tos-ipc, ADR 0001). Screens use only this module, never the backend directly.
import { useEffect, useRef } from "react";
import type { Event, Reply } from "./types";
import type { Backend, Call } from "./core.ts";
import { mockBackend } from "./mock.ts";

export type * from "./types";

export * from "./core.ts";

// shortcut: mock only, in the browser and in Tauri alike; P3-6 picks the agent backend inside Tauri.
const backend: Backend = mockBackend();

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

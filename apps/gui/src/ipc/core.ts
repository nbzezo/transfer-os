// Types and error shared by the IPC module and its backends (kept apart so backends don't import index.ts).
import type { Event, IpcError, Reply, Request } from "./types";

/** Must equal `tos_ipc::PROTOCOL_VERSION` (crates/tos-ipc/src/lib.rs); tests/ipc-mock.test.ts checks it. */
export const PROTOCOL = 1;

type DistributiveOmit<T, K extends PropertyKey> = T extends unknown ? Omit<T, K> : never;
/** One call without its wire envelope: `{ method, params }`. The Rust side adds `id` and framing. */
export type Call = DistributiveOmit<Request, "id">;
export type Method = Call["method"];

export interface Backend {
  /** Resolves with the reply, rejects with `IpcFailure`. */
  call(c: Call): Promise<Reply>;
  /** Agent events (progress, pairing code, user tasks...); returns the unsubscribe function. */
  onEvent(listener: (e: Event) => void): () => void;
}

/** The agent answered with an error; `message` is Vietnamese, fit to show the user. */
export class IpcFailure extends Error {
  readonly code: IpcError["code"];
  constructor(error: IpcError) {
    super(error.message);
    this.code = error.code;
  }
}

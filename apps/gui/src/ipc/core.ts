// Types and error shared by the IPC module and its backends (kept apart so backends don't import index.ts).
import type { AppId, Event, IpcError, ItemId, Reply, Request } from "./types";

/** Must equal `tos_ipc::PROTOCOL_VERSION` (crates/tos-ipc/src/lib.rs); tests/ipc-mock.test.ts checks it. */
export const PROTOCOL = 1;

type DistributiveOmit<T, K extends PropertyKey> = T extends unknown ? Omit<T, K> : never;
/** One call without its wire envelope: `{ method, params }`. The Rust side adds `id` and framing. */
export type Call = DistributiveOmit<Request, "id">;
export type Method = Call["method"];

/**
 * Screen state that survives a webview reload (ADR 0011 mục 2): role, link, drive folder, open and finished
 * package. Kept in the memory of the src-tauri process (`src-tauri/src/ui_state.rs`), never in browser storage
 * (ADR 0018 mục 1). Field names match the Rust struct.
 */
export type UiState = {
  role?: "source" | "target";
  link?: "network" | "drive";
  drive_dir?: string;
  package?: string;
  finished_package?: string;
};

export interface UiStateStore {
  get(): Promise<UiState>;
  /** Replace the whole state. */
  set(state: UiState): Promise<void>;
}

export interface Backend {
  /** Resolves with the reply, rejects with `IpcFailure`. */
  call(c: Call): Promise<Reply>;
  /** Agent events (progress, pairing code, user tasks...); returns the unsubscribe function. */
  onEvent(listener: (e: Event) => void): () => void;
}

/**
 * Every `File`/`Directory` under (or equal to) one app's `install_dir`, from src-tauri (`install_trees_of`): the same
 * loose NTFS comparison as `Manifest::narrowed` (ADR 0014 mục 8 bước 3), which TypeScript cannot do. `ancestors[n]`:
 * the tree folders `narrowed` keeps on its own when `items[n]` is chosen (its parent folders).
 */
export type AppTree = { app: AppId; items: ItemId[]; parents: [ItemId, ItemId[]][] };
/** `install_trees_of`: the trees, and `refused`, the words of `narrowed` refusing an incomplete one (tos-model). */
export type InstallTrees = { trees: AppTree[]; refused: string };

/** The agent answered with an error; `message` is Vietnamese, fit to show the user. */
export class IpcFailure extends Error {
  readonly code: IpcError["code"];
  constructor(error: IpcError) {
    super(error.message);
    this.code = error.code;
  }
}

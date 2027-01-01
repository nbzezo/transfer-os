// Agent backend inside Tauri: `ipc_call` in src-tauri/src/agent.rs starts tos-agent through UAC on first use.
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { IpcFailure, type Backend, type InstallTrees, type UiState, type UiStateStore } from "./core.ts";
import type { Event, IpcError, Manifest, Reply } from "./types";

const isIpcError = (e: unknown): e is IpcError => typeof e === "object" && e !== null && "code" in e && "message" in e;

/** Screen state in the src-tauri process (`ui_state_get`, `ui_state_set`). */
export function tauriUiState(): UiStateStore {
  return {
    get: () => invoke<UiState>("ui_state_get"),
    set: (value) => invoke("ui_state_set", { value }),
  };
}

/** Install trees of `manifest`'s apps (`install_trees_of` in src-tauri/src/install_tree.rs). */
export const tauriInstallTrees = (manifest: Manifest) => invoke<InstallTrees>("install_trees_of", { manifest });

export function tauriBackend(): Backend {
  return {
    async call(c) {
      try {
        return await invoke<Reply>("ipc_call", { call: c });
      } catch (e) {
        throw isIpcError(e) ? new IpcFailure(e) : new IpcFailure({ code: "failed", message: String(e) });
      }
    },
    onEvent(listener) {
      const off = listen<Event>("ipc-event", (e) => listener(e.payload));
      return () => void off.then((f) => f());
    },
  };
}

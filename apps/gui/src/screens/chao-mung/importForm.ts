// New machine, drive: what `import_from` sends and what the welcome screen asks next (ADR 0015 mục 7, ADR 0016
// mục 7, P6-3 (a2)). Plain functions so tests run them without a browser. The password lives in the screen's state
// for one call only: it is cleared before the call, so a retry always asks for it again.
import type { Call } from "../../ipc/core.ts";
import { IpcFailure } from "../../ipc/core.ts";

/**
 * Why the screen asks for the pre-sync folder: the agent found none beside the hand-over (`base_missing`), or the
 * one it found or was given does not fit (`base_mismatch`: another password, changed or replaced, or a folder not
 * named after the pre-sync).
 */
export type BaseAsk = "missing" | "mismatch";

export interface ImportForm {
  dir: string;
  /** Pre-sync folder the user picked; sent only once the screen asks for it. */
  baseDir: string;
  askPassword: boolean;
  password: string;
}

/** `import_from` for this form: `base_dir` only after the agent asked for it, `password` only for an encrypted one. */
export function importCall(f: ImportForm, askBase: BaseAsk | null): Extract<Call, { method: "import_from" }> {
  const baseDir = f.baseDir.trim();
  return {
    method: "import_from",
    params: {
      dir: f.dir.trim(),
      ...(askBase && baseDir && { base_dir: baseDir }),
      ...(f.askPassword && { password: f.password }),
    },
  };
}

/** What a failed `import_from` asks of the screen next. */
export interface ImportNext {
  /** The package is encrypted: show the password field. */
  askPassword: boolean;
  /** Show the pre-sync folder field; `null` keeps what was asked before. */
  askBase: BaseAsk | null;
  /**
   * The agent stopped counting tries (`invalid_state` after a password was typed): nothing more is sent for this
   * package (or its pre-sync) until another folder is chosen.
   */
  locked: boolean;
}

export function importNext(e: unknown, askedPassword: boolean): ImportNext {
  const code = e instanceof IpcFailure ? e.code : null;
  return {
    askPassword: askedPassword || code === "password_required",
    askBase: code === "base_missing" ? "missing" : code === "base_mismatch" ? "mismatch" : null,
    locked: code === "invalid_state" && askedPassword,
  };
}

/** The import can be sent: a folder, a password when asked, a pre-sync folder when none was found beside. */
export function importReady(f: ImportForm, askBase: BaseAsk | null, locked: boolean): boolean {
  if (!f.dir.trim() || locked) return false;
  if (f.askPassword && !f.password) return false;
  return askBase !== "missing" || f.baseDir.trim() !== "";
}

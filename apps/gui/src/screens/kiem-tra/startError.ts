// What the new machine shows when `start` is refused (P6-3 (a2), ADR 0016 mục 5). No React or JSON imports, so
// Node tests run it. Decided by the agent's code and by what the GUI knows about the package, never by matching the
// agent's words.
import type { Key } from "../../i18n";
import { IpcFailure } from "../../ipc/core.ts";
import type { Link } from "../chao-mung/role";

export interface StartFailure {
  /** Our own words; `null`: show the agent's message (or the error itself when it is not the agent's answer). */
  key: Key | null;
  /**
   * Offer "Mở lại gói": the package (or its pre-sync) on the drive is not the one that was opened (the agent reads it
   * again by its `Pin` at `start`). Reopening starts over from Chào mừng: a new `import_from`, the password typed
   * again; nothing of the earlier opening is reused.
   */
  reopen: boolean;
}

/**
 * `handover`: the open package is a hand-over (`manifest.base`). `link`: how it came; only a package read from a
 * drive can change under the GUI (one received over the network sits in the agent's own folder).
 */
export function startFailure(e: unknown, handover: boolean, link: Link): StartFailure {
  if (!(e instanceof IpcFailure)) return { key: null, reopen: false };
  switch (e.code) {
    case "base_already_applied":
      // A hand-over on a pre-sync already applied here, or a full package an applied hand-over used as its base:
      // either way applying it would mix the two (one base for one hand-over, ADR 0016 mục 5).
      return {
        key: handover ? "preflight.startError.baseApplied" : "preflight.startError.consumedAsBase",
        reopen: false,
      };
    case "base_mismatch":
    case "base_missing":
      return { key: "preflight.startError.changed", reopen: link === "drive" };
    case "failed":
      // The agent's words (a package changed on the drive since it was opened, or `state.json` busy: try again by
      // hand). On a drive, opening it again is always a way out, so it is offered without reading the words.
      return { key: null, reopen: link === "drive" };
    default:
      return { key: null, reopen: false };
  }
}

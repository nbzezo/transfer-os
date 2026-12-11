// Which of our own words a failed agent call gets (P6-3 (a2)). No React or JSON imports, so Node tests run it;
// `failureText` (failure.ts) turns the key into text. The agent's message is Vietnamese and fit to show, except for
// the ADR 0016 base-package errors: those get our own wording (ADR 0016 mục 5, 6), which never names a folder. The
// wording depends on where the call came from: over the network the fix is to send a full package; from a drive it
// is to bring or pick the right pre-sync folder.
import type { Key } from "../i18n";
import type { ErrorCode } from "../ipc/types";

/**
 * Where the failed call came from:
 * - `network`: `unlock` of a package received over the network, and every call that is not one of the others
 *   (the default, so older callers keep their words);
 * - `drive-import`: `import_from` on the new machine;
 * - `drive-export`: `export_to` of a hand-over on the old machine (the pre-sync folder is `base_dir`).
 */
export type FailureWhere = "network" | "drive-import" | "drive-export";

/** Our own words for `code` from `where`; `null`: show the agent's message. */
export function failureKey(code: ErrorCode, where: FailureWhere = "network"): Key | null {
  if (where === "drive-export")
    switch (code) {
      case "password_required":
      case "wrong_password":
      case "base_missing":
      case "base_mismatch":
        return `export.baseError.${code}`;
    }
  if (where === "drive-import" && code === "base_missing") return "import.base.missing";
  if (where === "drive-import" && code === "base_mismatch") return "import.base.mismatch";
  switch (code) {
    case "base_missing":
    case "base_mismatch":
    case "base_already_applied":
      return `package.error.${code}`;
    default:
      return null;
  }
}

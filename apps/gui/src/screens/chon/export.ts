// What the old machine writes to the drive (ADR 0015 mục 7, ADR 0016 mục 5–7): the kind of package and its
// password. Plain functions so tests run them without a browser. The password lives in the sheet's component
// state only for one call (ADR 0015 mục 7): never in src/uiState.ts, never logged.
import type { Call } from "../../ipc/core.ts";

/** Full package (applied at once), pre-sync (kept, not applied, ADR 0016 mục 5), or hand-over on a pre-sync. */
export type PackageKind = "full" | "presync" | "handover";
export const PACKAGE_KINDS: readonly PackageKind[] = ["full", "presync", "handover"];

/** `tos_package::MIN_PASSWORD_CHARS`: characters after NFC, as the agent counts them. */
export const MIN_PASSWORD_CHARS = 8;

export interface ExportForm {
  dir: string;
  kind: PackageKind;
  /** Pre-sync package folder, for a hand-over. */
  baseDir: string;
  /** Unticking encryption is an explicit choice ("Không mã hóa gói"); encrypted is the default on every kind. */
  encrypt: boolean;
  password: string;
  again: string;
}

export type ExportProblem = "baseRequired" | "passwordShort" | "passwordMismatch";

export const passwordLength = (p: string) => [...p.normalize("NFC")].length;

/** Why the form cannot be sent yet; `null` when it can. The agent checks again (`bad_request`). */
export function exportProblem(f: ExportForm): ExportProblem | null {
  if (f.kind === "handover" && !f.baseDir.trim()) return "baseRequired";
  if (!f.encrypt) return null;
  if (passwordLength(f.password) < MIN_PASSWORD_CHARS) return "passwordShort";
  if (f.password !== f.again) return "passwordMismatch";
  return null;
}

/** `export_to` for a form `exportProblem` accepted: no `password` unless encrypting, `base_dir` only to hand over. */
export function exportCall(f: ExportForm): Extract<Call, { method: "export_to" }> {
  return {
    method: "export_to",
    params: {
      dir: f.dir,
      ...(f.kind === "presync" && { presync: true }),
      ...(f.kind === "handover" && { base_dir: f.baseDir.trim() }),
      ...(f.encrypt && { password: f.password }),
    },
  };
}

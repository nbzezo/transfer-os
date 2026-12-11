// Text for a failed agent call. The agent's message is Vietnamese and fit to show, except for the ADR 0016
// base-package errors: those get our own wording (ADR 0016 mục 5, 6), which never names a folder.
import { t } from "../i18n";
import { IpcFailure, type ErrorCode } from "../ipc";

const BASE = ["base_missing", "base_mismatch", "base_already_applied"] as const satisfies readonly ErrorCode[];
const isBase = (code: ErrorCode): code is (typeof BASE)[number] => (BASE as readonly ErrorCode[]).includes(code);

/** `fallback` for anything that is not the agent's answer (a bug, a lost connection). */
export function failureText(e: unknown, fallback: string): string {
  if (!(e instanceof IpcFailure)) return fallback;
  return isBase(e.code) ? t(`package.error.${e.code}`) : e.message;
}

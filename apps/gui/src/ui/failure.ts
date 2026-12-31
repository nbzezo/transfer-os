// Text for a failed agent call: our own words where `failureKey` has some, the agent's Vietnamese message otherwise.
import { t } from "../i18n";
import { IpcFailure } from "../ipc";
import { failureKey, type FailureWhere } from "./failureKey";

export type { FailureWhere };

/** `fallback` for anything that is not the agent's answer (a bug, a lost connection). */
export function failureText(e: unknown, fallback: string, where: FailureWhere = "network"): string {
  if (!(e instanceof IpcFailure)) return fallback;
  const key = failureKey(e.code, where);
  return key ? t(key) : e.message;
}

// Launch check results on Hoàn tất (ADR 0014 mục 9). No React or JSON imports, so Node tests run it.
import type { AppId, LaunchOutcome, Report } from "../../ipc/types";

/** `0xC0000135` STATUS_DLL_NOT_FOUND: the process ended before it ran, a DLL or runtime is missing. */
export const DLL_NOT_FOUND = 0xc0000135;
/** `0xC000007B` STATUS_INVALID_IMAGE_FORMAT: a DLL or runtime of the wrong kind (32/64-bit) or damaged. */
export const BAD_IMAGE = 0xc000007b;
/** `ERROR_ELEVATION_REQUIRED`: the exe asks for admin rights; not a copy error. */
export const ELEVATION_REQUIRED = 740;

/** Passed = still running at the timeout (then closed), or exited with 0 (ADR 0014 mục 9). */
export function launchPassed(l: LaunchOutcome): boolean {
  return l.status === "running" || (l.status === "exited" && l.code === 0);
}

/** A code as Windows shows it: NTSTATUS-sized values in hex (`0xC0000135`), small Win32 codes in decimal. */
export function codeText(code: number): string {
  return code > 0xffff ? `0x${code.toString(16).toUpperCase().padStart(8, "0")}` : String(code);
}

/** Path of the hint in vi.json (`done.launch.hint`) and its placeholders. Exit codes and start codes are read
 * apart: the NTSTATUS values come as the process's exit code, 740 only as a start failure. */
export function launchHint(l: LaunchOutcome): { key: string; vars?: { code: string } } {
  const key = (k: string, code?: number) => ({
    key: `done.launch.hint.${k}`,
    ...(code === undefined ? {} : { vars: { code: codeText(code) } }),
  });
  switch (l.status) {
    case "running":
      return key("running");
    case "exited":
      if (l.code === 0) return key("exited");
      if (l.code === DLL_NOT_FOUND) return key("missingDll");
      if (l.code === BAD_IMAGE) return key("badImage");
      return key("exitedCode", l.code);
    case "start_failed":
      switch (l.win32) {
        case ELEVATION_REQUIRED:
          return key("elevation");
        case 2:
        case 3:
          return key("notFound");
        case 5:
          return key("denied");
        case 87:
          return key("badPath");
        case 193:
          return key("badFormat");
        case 1460:
          return key("notClosed");
        default:
          return key("startFailed", l.win32);
      }
  }
}

export interface LaunchRow {
  app: AppId;
  name: string;
  passed: boolean;
  hint: { key: string; vars?: { code: string } };
}

/** Apps of the report that were run (`launch` set), in report order. `None` means not run, so no row: not a
 * failure, and an old report has none. */
export function launchRows(report: Report | undefined): LaunchRow[] {
  return (report?.apps ?? []).flatMap((a) =>
    a.launch ? [{ app: a.app, name: a.name, passed: launchPassed(a.launch), hint: launchHint(a.launch) }] : [],
  );
}

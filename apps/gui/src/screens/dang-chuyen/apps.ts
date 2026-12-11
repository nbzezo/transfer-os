// App rows on Đang chuyển from `Event::App` (ADR 0013 mục 3). No React or JSON imports, so Node tests run it.
import type { AppId, AppRecord, AppState, Manifest } from "../../ipc/types";

/** Last state the agent sent for each app. */
export type AppStates = ReadonlyMap<AppId, AppState>;

/** A newer event replaces the older one for the same app. */
export function withAppState(states: AppStates, app: AppId, state: AppState): AppStates {
  return new Map(states).set(app, state);
}

/** Apps of the open package that have a state, in package order. Ids the package does not have are left out. */
export function appRows(m: Manifest | undefined, states: AppStates): { app: AppRecord; state: AppState }[] {
  if (!m) return [];
  return m.apps.flatMap((app) => {
    const state = states.get(app.id);
    return state ? [{ app, state }] : [];
  });
}

/** How a state reads: still working, done well, done needing the user, or left alone. */
export type Tone = "busy" | "ok" | "warn" | "none";

/** Path of the state's text in vi.json (`transfer.appState`), with its placeholders, and its tone. */
export function appStateText(s: AppState): { key: string; vars?: { n: number }; tone: Tone } {
  switch (s.state) {
    case "installing":
      // `attempt` counts from 1 (`AppResult::attempts`): only a retry says which run it is.
      return s.attempt > 1
        ? { key: "transfer.appState.retrying", vars: { n: s.attempt }, tone: "busy" }
        : { key: "transfer.appState.installing", tone: "busy" };
    case "applying":
    case "checking":
      return { key: `transfer.appState.${s.state}`, tone: "busy" };
    case "done": {
      const key = `transfer.appState.done.${s.outcome}`;
      switch (s.outcome) {
        case "installed":
        case "installed_reboot_required":
        case "already_installed":
        case "copied":
          return { key, tone: "ok" };
        case "failed":
        case "uncertain":
        case "manual":
        case "copied_partly":
          return { key, tone: "warn" };
        case "skipped":
          return { key, tone: "none" };
      }
    }
  }
}

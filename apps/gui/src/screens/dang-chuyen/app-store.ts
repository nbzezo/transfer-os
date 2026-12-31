// App states from `Event::App` (ADR 0013 mục 3) and warnings of the package being put in place, kept from app start
// like the open package (dang-nhan/package.ts): the agent can send the first ones before Đang chuyển is shown, since
// the screen mounts only after `start` answers ("Tài khoản … đang đăng nhập" always comes before that answer).
// Page memory only, like the manifest the app names come from.
import { onEvent } from "../../ipc";
import { withAppState, type AppStates } from "./apps";

let states: AppStates = new Map();
let warnings: readonly string[] = [];
const listeners = new Set<() => void>();

onEvent((e) => {
  if (e.event === "package_ready") states = new Map(); // another package, other app ids
  else if (e.event === "app") states = withAppState(states, e.data.app, e.data.state);
  else if (e.event === "warning") warnings = [...warnings, e.data.message];
  else return;
  listeners.forEach((l) => l());
});

/** Last state the agent sent for each app of the open package. */
export const appStates = () => states;

/** Warnings the agent sent since `forgetWarnings`. */
export const applyWarnings = () => warnings;

/** Call right before `start` on the new machine: what came earlier is not about this run. */
export function forgetWarnings() {
  warnings = [];
}

/** Call `l` when an app state or the warnings change. */
export function onAppStore(l: () => void) {
  listeners.add(l);
  return () => void listeners.delete(l);
}

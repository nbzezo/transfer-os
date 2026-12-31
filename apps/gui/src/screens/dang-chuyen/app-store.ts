// App states from `Event::App` (ADR 0013 mục 3), kept from app start like the open package (dang-nhan/package.ts):
// the agent can send the first ones before Đang chuyển is shown, since the screen mounts only after `start` answers.
// Page memory only, like the manifest the app names come from.
import { onEvent } from "../../ipc";
import { withAppState, type AppStates } from "./apps";

let states: AppStates = new Map();
const listeners = new Set<() => void>();

onEvent((e) => {
  if (e.event === "package_ready") states = new Map(); // another package, other app ids
  else if (e.event === "app") states = withAppState(states, e.data.app, e.data.state);
  else return;
  listeners.forEach((l) => l());
});

/** Last state the agent sent for each app of the open package. */
export const appStates = () => states;

/** Call `l` when an app state changes. */
export function onAppStates(l: () => void) {
  listeners.add(l);
  return () => void listeners.delete(l);
}

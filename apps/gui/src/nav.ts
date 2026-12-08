import { useSyncExternalStore } from "react";

/** Wizard order (Migration Assistant flow). Settings/log sits outside the flow. */
export const FLOW = ["chao-mung", "ket-noi", "quet", "chon", "kiem-tra", "dang-chuyen", "hoan-tat"] as const;
export type ScreenId = (typeof FLOW)[number] | "cai-dat";

// Hash routing (#/chon) so every screen has a URL for review and screenshots.
function current(): ScreenId {
  const id = location.hash.replace(/^#\/?/, "");
  return id === "cai-dat" || (FLOW as readonly string[]).includes(id) ? (id as ScreenId) : "chao-mung";
}

function subscribe(onChange: () => void) {
  addEventListener("hashchange", onChange);
  return () => removeEventListener("hashchange", onChange);
}

export const useScreen = () => useSyncExternalStore(subscribe, current);

// Last wizard screen shown, so leaving Settings returns there even when Settings was opened first.
let lastFlow: ScreenId = current() === "cai-dat" ? "chao-mung" : current();
addEventListener("hashchange", () => {
  if (current() !== "cai-dat") lastFlow = current();
});

/** Close Settings: back to the wizard screen the user came from (`chao-mung` if none). */
export const leaveSettings = () => go(lastFlow);

export function go(id: ScreenId) {
  location.hash = `/${id}`;
}

/** Previous/next step in the flow. */
export function step(from: ScreenId, delta: 1 | -1) {
  const i = FLOW.indexOf(from as (typeof FLOW)[number]);
  go(FLOW[Math.min(Math.max(i + delta, 0), FLOW.length - 1)]);
}

import { useSyncExternalStore } from "react";
import type { Role } from "./ipc";
import { machineLink, machineRole, type Link } from "./screens/chao-mung/role";

/** Every wizard screen. Settings/log sits outside the flow. */
const SCREENS = [
  "chao-mung",
  "ket-noi",
  "quet",
  "chon",
  "dang-gui",
  "dang-nhan",
  "kiem-tra",
  "dang-chuyen",
  "hoan-tat",
] as const;
export type FlowId = (typeof SCREENS)[number];
export type ScreenId = FlowId | "cai-dat";

/**
 * Screens in order for this machine (ADR 0011 mục 3): the old machine pairs, scans, chooses and sends; the new
 * machine pairs, receives, then maps and trims what came, checks and applies. A drive replaces pairing.
 */
export function flowFor(role: Role, link: Link): FlowId[] {
  const pair: FlowId[] = link === "network" ? ["ket-noi"] : [];
  return role === "source"
    ? ["chao-mung", ...pair, "quet", "chon", "dang-gui"]
    : ["chao-mung", ...pair, "dang-nhan", "chon", "kiem-tra", "dang-chuyen", "hoan-tat"];
}

export const flow = () => flowFor(machineRole(), machineLink());

// Hash routing (#/chon) so every screen has a URL for review and screenshots.
function current(): ScreenId {
  const id = location.hash.replace(/^#\/?/, "");
  return id === "cai-dat" || (SCREENS as readonly string[]).includes(id) ? (id as ScreenId) : "chao-mung";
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

/** Previous/next step in this machine's flow. */
export function step(from: ScreenId, delta: 1 | -1) {
  const f = flow();
  const i = f.indexOf(from as FlowId);
  go(f[Math.min(Math.max(i + delta, 0), f.length - 1)]);
}

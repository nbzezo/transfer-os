// Packages the new machine received over the network (`list_received`, ADR 0016 mục 5): which ones can still be
// opened here, and how each is named. Plain functions so tests run them without a browser.
import type { ReceivedPackage } from "../../ipc/types";

/**
 * Encrypted, never applied (or rolled back), and not opened in this session: those wait for "Mở gói". Packages in
 * the clear opened when they came; applied ones are done.
 */
export function openable(list: readonly ReceivedPackage[], openedInSession: (id: string) => boolean) {
  return list.filter(
    (p) => p.encrypted && (p.apply === "none" || p.apply === "rolled_back") && !openedInSession(p.package_id),
  );
}

/** Text key and values for a package's name: the old machine and day only when the agent read them (`opened`). */
export function receivedName(p: ReceivedPackage): {
  key: "locked.from" | "locked.received";
  name?: string;
  at: number;
} {
  return p.opened
    ? { key: "locked.from", name: p.opened.source_hostname, at: p.opened.created_unix }
    : { key: "locked.received", at: p.received_unix };
}

/**
 * The agent's `Warning` on the new machine while the old one is away (`PairingEvent::Interrupted`). Over the network
 * an old machine sending with a password drops the connection on purpose to run Argon2, then comes back (ADR 0016
 * mục 6), so this waits `RECONNECT_GRACE_MS` before it is shown.
 */
export const INTERRUPTED_PREFIX = "Kết nối với máy cũ bị gián đoạn";
export const RECONNECT_GRACE_MS = 15_000;
export const isInterruption = (message: string) => message.startsWith(INTERRUPTED_PREFIX);

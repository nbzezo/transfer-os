// Scan result shared by Quét and Chọn. Screen state, not contract, so it lives here and not in src/ipc.
import { call, expect, type Manifest } from "../../ipc";

let manifest: Manifest | null = null;
let pending: Promise<Manifest> | null = null;

/** Manifest of the last finished scan, if any. */
export const scanned = () => manifest;

/** Start a scan, or join the one running (or finished). A failed or cancelled scan can be started again. */
export function scan(): Promise<Manifest> {
  if (!pending) {
    const p: Promise<Manifest> = call({ method: "scan", params: {} }).then((r) => {
      const m = expect(r, "manifest");
      if (pending === p) manifest = m;
      return m;
    });
    p.catch(() => {
      if (pending === p) pending = null;
    });
    pending = p;
  }
  return pending;
}

/** Cancel the running scan; the next `scan()` starts afresh. */
export function cancelScan() {
  pending = null;
  return call({ method: "cancel" });
}

/** Forget the last scan once its package is sent: choosing again needs a new scan and package id (ADR 0011). */
export function forgetScan() {
  pending = null;
  manifest = null;
}

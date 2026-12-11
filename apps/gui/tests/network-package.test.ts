// Encrypted packages over the network (ADR 0015 mục 7, ADR 0016 mục 5–7; P6-1b GUI): the send form's checks and the
// `start` it makes, which received packages can be opened, and the mock agent's answers to `start`, `unlock` and
// `list_received`. Passwords are made per run. Run: npm test
import { test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { AGENT_TEXT, interruptedText, mockBackend, type MockBackend } from "../src/ipc/mock.ts";
import { IpcFailure } from "../src/ipc/core.ts";
import {
  exportProblem,
  MIN_PASSWORD_CHARS,
  sendProblem,
  sendsEncrypted,
  startCall,
  type SendForm,
} from "../src/screens/chon/export.ts";
import { isInterruption, openable, receivedName } from "../src/screens/dang-nhan/received.ts";
import type { Event, Plan, ReceivedPackage } from "../src/ipc/types";

const password = () => randomBytes(12).toString("base64url");
const form = (f: Partial<SendForm> = {}): SendForm => {
  const p = f.password ?? password();
  return { kind: "full", base: "", encrypt: true, password: p, again: p, ...f };
};
const failsWith = (code: string, message?: string) => (e: unknown) =>
  e instanceof IpcFailure && e.code === code && (message === undefined || e.message === message);
const settle = async (until: () => boolean) => {
  for (let i = 0; i < 500 && !until(); i++) await new Promise((r) => setTimeout(r, 0));
  assert.ok(until(), "the mock never got there");
};

test("sending is encrypted by default; short or mistyped passwords stop it, with the export's own rules", () => {
  assert.equal(sendProblem(form()), null);
  const short = "x".repeat(MIN_PASSWORD_CHARS - 1);
  assert.equal(sendProblem(form({ password: short, again: short })), "passwordShort");
  const composed = "é".normalize("NFD").repeat(MIN_PASSWORD_CHARS - 1); // characters after NFC, as the agent counts
  assert.equal(sendProblem(form({ password: composed, again: composed })), "passwordShort");
  const p = password();
  assert.equal(sendProblem(form({ password: p, again: `${p}x` })), "passwordMismatch");
  // Same answers as the drive's form for the same password (one rule, one constant).
  for (const pw of [short, composed, p])
    assert.equal(
      sendProblem(form({ password: pw, again: pw })),
      exportProblem({ dir: "E:\\T", kind: "full", baseDir: "", encrypt: true, password: pw, again: pw }),
    );
  assert.equal(sendProblem(form({ encrypt: false, password: "", again: "" })), null, "no password when unticked");
});

test("start carries { password } when encrypted and params: null only for a full package sent in the clear", () => {
  const p = password();
  assert.deepEqual(startCall(form({ password: p, again: p })), { method: "start", params: { password: p } });
  assert.deepEqual(startCall(form({ encrypt: false, password: "left over", again: "left over" })), {
    method: "start",
    params: null,
  });
});

test("pre-sync and hand-over over the network are always encrypted, whatever the tick says", () => {
  for (const kind of ["presync", "handover"] as const) {
    assert.equal(sendsEncrypted({ kind, encrypt: false }), true, kind);
    const f = form({ kind, base: "b1", encrypt: false, password: "", again: "" });
    assert.equal(sendProblem(f), "passwordShort", `${kind}: a password is still asked for`);
  }
  const p = password();
  assert.deepEqual(startCall(form({ kind: "presync", password: p, again: p })).params, { presync: true, password: p });
  assert.equal(sendProblem(form({ kind: "handover", base: "" })), "baseRequired");
  assert.deepEqual(startCall(form({ kind: "handover", base: "b1", password: p, again: p })).params, {
    base: "b1",
    password: p,
  });
});

const pkg = (p: Partial<ReceivedPackage>): ReceivedPackage => ({
  package_id: "p",
  received_unix: 1_796_083_200,
  encrypted: true,
  incremental: false,
  apply: "none",
  ...p,
});

test("received packages offered to open: encrypted, not applied, not opened in this session", () => {
  const list = [
    pkg({ package_id: "a" }),
    pkg({ package_id: "b", apply: "rolled_back" }),
    pkg({ package_id: "c", apply: "applied" }),
    pkg({ package_id: "d", apply: "applying" }),
    pkg({ package_id: "e", encrypted: false }),
    pkg({ package_id: "f" }),
  ];
  assert.deepEqual(
    openable(list, (id) => id === "f").map((p) => p.package_id),
    ["a", "b"],
  );
});

test("a received package is named by its old machine and day only once the agent read them", () => {
  assert.deepEqual(receivedName(pkg({})), { key: "locked.received", at: 1_796_083_200 });
  const opened = { source_hostname: "LAPTOP-KETOAN", created_unix: 1_733_731_200, presync: true };
  assert.deepEqual(receivedName(pkg({ opened })), { key: "locked.from", name: "LAPTOP-KETOAN", at: 1_733_731_200 });
});

test("the agent's interruption warning is recognised; other warnings are not", () => {
  assert.ok(isInterruption(interruptedText("máy cũ đóng kết nối")));
  assert.ok(!isInterruption("Kết nối với máy mới bị gián đoạn (x); đang nối lại."));
  assert.ok(!isInterruption("Bỏ qua tệp đang bị khóa."));
});

/** Old machine paired with the new one, scanned and chosen: ready for `start`. */
async function sourceReady(b: MockBackend) {
  const events: Event[] = [];
  b.onEvent((e) => events.push(e));
  await b.call({ method: "pair", params: { role: "source", peer: "192.168.1.57" } });
  await b.call({ method: "confirm_code", params: { matches: true } });
  await settle(() => events.some((e) => e.event === "paired"));
  const m = await b.call({ method: "scan", params: {} });
  assert.equal(m.type, "manifest");
  const plan: Plan = {
    package_id: m.type === "manifest" ? m.value.package_id : "",
    selected: [],
    user_map: [],
    apps: [],
    on_conflict: "keep_both",
  };
  await b.call({ method: "set_plan", params: { plan } });
  return events;
}

test("mock start on the old machine: the agent's checks, then only whether a password came is kept", async () => {
  const b = mockBackend({ tick: 0, steps: 1 });
  b.setBaseCandidates([{ package_id: "b1", created_unix: 1, source_hostname: "" }]);
  await sourceReady(b);
  const p = password();
  const start = (params: object | null) => b.call({ method: "start", params } as never);
  await assert.rejects(start({ presync: true }), failsWith("bad_request", AGENT_TEXT.presyncNeedsPassword));
  await assert.rejects(start({ base: "b1" }), failsWith("bad_request", AGENT_TEXT.baseNeedsPassword));
  await assert.rejects(start({ base: "zz", password: p }), failsWith("bad_request", AGENT_TEXT.baseNotListed));
  await assert.rejects(
    start({ presync: true, base: "b1", password: p }),
    failsWith("bad_request", AGENT_TEXT.presyncWithBase),
  );
  await assert.rejects(start({ password: "short" }), failsWith("bad_request", AGENT_TEXT.shortPassword));
  await start({ base: "B1", password: p });
  assert.deepEqual(b.starts(), [{ nullParams: false, presync: false, base: "B1", encrypted: true }]);
  assert.ok(!JSON.stringify(b.starts()).includes(p));
});

test("mock send failure: the agent's words as a warning, then unpaired", async () => {
  const b = mockBackend({ tick: 0, steps: 1 });
  const events = await sourceReady(b);
  await b.call({ method: "start", params: null });
  b.sendFailed("Máy mới dừng nhận gói: không đủ chỗ trống");
  const tail = events.slice(-2).map((e) => e.event);
  assert.deepEqual(tail, ["warning", "unpaired"]);
});

/** New machine: an encrypted package came over the network; resolves with its id from `package_locked`. */
async function lockedArrived(b: MockBackend, p: string) {
  const events: Event[] = [];
  b.onEvent((e) => events.push(e));
  b.nextPackage({ password: p, presync: true });
  b.deliver();
  await settle(() => events.some((e) => e.event === "package_locked"));
  assert.ok(!events.some((e) => e.event === "package_ready"), "not opened before unlock");
  const e = events.find((e) => e.event === "package_locked");
  return { id: e && e.event === "package_locked" ? e.data.package_id : "", events };
}

test("mock: an encrypted package over the network comes locked, listed, and opens with the right password", async () => {
  const b = mockBackend({ tick: 0, steps: 1 });
  const p = password();
  const { id, events } = await lockedArrived(b, p);
  const listed = await b.call({ method: "list_received" });
  assert.equal(listed.type, "received");
  const entry = listed.type === "received" ? listed.value[0] : null;
  assert.equal(entry?.package_id, id);
  assert.equal(entry?.encrypted, true);
  assert.equal(entry?.opened, undefined, "no name or day before unlock");
  assert.ok(!JSON.stringify(listed).includes(p));

  await assert.rejects(
    b.call({ method: "unlock", params: { package_id: id } }),
    failsWith("password_required", AGENT_TEXT.passwordRequired),
  );
  await b.call({ method: "unlock", params: { package_id: id, password: p } });
  await settle(() => events.some((e) => e.event === "package_ready"));
  const ready = events.find((e) => e.event === "package_ready");
  assert.ok(ready && ready.event === "package_ready" && ready.data.encrypted && ready.data.presync);
  const after = await b.call({ method: "list_received" });
  assert.equal(after.type === "received" && after.value[0].opened?.source_hostname, "LAPTOP-KETOAN");
});

test("mock unlock: three wrong passwords, then the agent's invalid_state even for the right one", async () => {
  const b = mockBackend({ tick: 0, steps: 1 });
  const p = password();
  const { id } = await lockedArrived(b, p);
  for (let i = 0; i < 3; i++)
    await assert.rejects(
      b.call({ method: "unlock", params: { package_id: id, password: `${p}-${i}` } }),
      failsWith("wrong_password", AGENT_TEXT.wrongPassword),
    );
  await assert.rejects(
    b.call({ method: "unlock", params: { package_id: id, password: p } }),
    failsWith("invalid_state", AGENT_TEXT.tooManyWrong),
  );
  await assert.rejects(
    b.call({ method: "unlock", params: { package_id: "khong-co", password: p } }),
    failsWith("invalid_state"),
  );
});

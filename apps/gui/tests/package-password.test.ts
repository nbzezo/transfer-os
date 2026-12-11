// Package password and kind (ADR 0015 mục 7, ADR 0016 mục 5–7): the export form's checks and the call it makes,
// and the mock agent's answers to an encrypted, pre-sync or hand-over package. Passwords are made per run.
// Run: npm test
import { test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { AGENT_TEXT, mockBackend } from "../src/ipc/mock.ts";
import { IpcFailure } from "../src/ipc/core.ts";
import { exportCall, exportProblem, type ExportForm } from "../src/screens/chon/export.ts";
import type { Event, Plan } from "../src/ipc/types";

const password = () => randomBytes(12).toString("base64url");
const form = (f: Partial<ExportForm> = {}): ExportForm => {
  const p = f.password ?? password();
  return { dir: "E:\\TransferOS", kind: "full", baseDir: "", encrypt: true, password: p, again: p, ...f };
};
const failsWith = (code: string, message?: string) => (e: unknown) =>
  e instanceof IpcFailure && e.code === code && (message === undefined || e.message === message);

test("export is encrypted by default: a short or mistyped password stops it before the agent", () => {
  assert.equal(exportProblem(form()), null);
  assert.equal(exportProblem(form({ password: "1234567", again: "1234567" })), "passwordShort");
  // Characters after NFC, as the agent counts: "e" + combining acute is one character.
  const composed = "é".normalize("NFD").repeat(7);
  assert.equal(exportProblem(form({ password: composed, again: composed })), "passwordShort");
  const p = password();
  assert.equal(exportProblem(form({ password: p, again: `${p}x` })), "passwordMismatch");
  assert.equal(exportProblem(form({ encrypt: false, password: "", again: "" })), null, "no password when unticked");
});

test("export_to carries the password only when encrypting, presync and base_dir only for their kind", () => {
  const p = password();
  assert.deepEqual(exportCall(form({ password: p, again: p })), {
    method: "export_to",
    params: { dir: "E:\\TransferOS", password: p },
  });
  const plain = exportCall(form({ encrypt: false, password: "left over", again: "left over" }));
  assert.ok(!("password" in plain.params), "unencrypted: no password field at all");
  assert.equal(exportCall(form({ kind: "presync" })).params.presync, true);
  assert.ok(!("base_dir" in exportCall(form({ kind: "presync", baseDir: "E:\\x" })).params));

  assert.equal(exportProblem(form({ kind: "handover", baseDir: "  " })), "baseRequired");
  const handover = exportCall(form({ kind: "handover", baseDir: " E:\\TransferOS\\abc " })).params;
  assert.equal(handover.base_dir, "E:\\TransferOS\\abc");
  assert.ok(!("presync" in handover));
});

/** Old machine, scanned and chosen: ready for `export_to`. */
async function chosen() {
  const b = mockBackend({ tick: 0, steps: 1 });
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
  return b;
}

test("mock export_to: short password refused like the agent, base errors on request, no password kept", async () => {
  const b = await chosen();
  await assert.rejects(
    b.call({ method: "export_to", params: { dir: "E:\\T", password: "short" } }),
    failsWith("bad_request", AGENT_TEXT.shortPassword),
  );
  b.failNext("export_to", "base_missing");
  await assert.rejects(
    b.call({ method: "export_to", params: { dir: "E:\\T", base_dir: "E:\\T\\a" } }),
    failsWith("base_missing"),
  );
  const p = password();
  await b.call({ method: "export_to", params: { dir: "E:\\T", base_dir: "E:\\T\\a", password: p } });
  assert.deepEqual(b.exports(), [{ dir: "E:\\T", presync: false, base_dir: "E:\\T\\a", encrypted: true }]);
  assert.ok(!JSON.stringify(b.exports()).includes(p));
});

function target() {
  const b = mockBackend({ tick: 0, steps: 1 });
  const events: Event[] = [];
  b.onEvent((e) => events.push(e));
  const ready = async () => {
    for (let i = 0; i < 500 && !events.some((e) => e.event === "package_ready"); i++)
      await new Promise((r) => setTimeout(r, 0));
    const e = events.find((e) => e.event === "package_ready");
    assert.ok(e && e.event === "package_ready", "package_ready never came");
    return e.data;
  };
  return { b, ready };
}

test("mock import of an encrypted package: asks, then opens with the right password, encrypted = true", async () => {
  const { b, ready } = target();
  const p = password();
  b.nextPackage({ password: p });
  const dir = "E:\\TransferOS\\pkg";
  await assert.rejects(
    b.call({ method: "import_from", params: { dir } }),
    failsWith("password_required", AGENT_TEXT.passwordRequired),
  );
  await b.call({ method: "import_from", params: { dir, password: p } });
  assert.equal((await ready()).encrypted, true);
});

test("mock import: three wrong passwords, then invalid_state even for the right one", async () => {
  const { b } = target();
  const p = password();
  b.nextPackage({ password: p });
  const dir = "E:\\TransferOS\\pkg";
  for (let i = 0; i < 3; i++)
    await assert.rejects(
      b.call({ method: "import_from", params: { dir, password: `${p}-${i}` } }),
      failsWith("wrong_password", AGENT_TEXT.wrongPassword),
    );
  await assert.rejects(
    b.call({ method: "import_from", params: { dir, password: p } }),
    failsWith("invalid_state", AGENT_TEXT.tooManyWrong),
  );
});

test("mock import of a plain, pre-sync or hand-over package says so in package_ready", async () => {
  const plain = target();
  await plain.b.call({ method: "import_from", params: { dir: "E:\\T\\p" } });
  const r = await plain.ready();
  assert.equal(r.encrypted, false);
  assert.ok(!r.presync && !r.base);

  const pre = target();
  pre.b.nextPackage({ presync: true });
  await pre.b.call({ method: "import_from", params: { dir: "E:\\T\\p" } });
  assert.equal((await pre.ready()).presync, true);

  const hand = target();
  hand.b.nextPackage({ base: "base-1" });
  await hand.b.call({ method: "import_from", params: { dir: "E:\\T\\p" } });
  assert.equal((await hand.ready()).base, "base-1");

  const lost = target();
  lost.b.failNext("import_from", "base_already_applied");
  await assert.rejects(
    lost.b.call({ method: "import_from", params: { dir: "E:\\T\\p" } }),
    failsWith("base_already_applied"),
  );
});

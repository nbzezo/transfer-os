// Hand-over packages on a drive in the GUI (P6-3 (a2), ADR 0016 mục 7): what `import_from` sends, the words for the
// agent's base errors by where the call came from, what Kiểm tra trước says when `start` is refused, and the mock
// agent's order of checks. Passwords are made per run.
// Run: npm test
import { test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import vi from "../src/i18n/vi.json" with { type: "json" };
import { AGENT_TEXT, mockBackend } from "../src/ipc/mock.ts";
import { IpcFailure } from "../src/ipc/core.ts";
import { MANIFEST } from "../src/ipc/mock-data.ts";
import type { ErrorCode, Plan } from "../src/ipc/types";
import { importCall, importNext, importReady, type ImportForm } from "../src/screens/chao-mung/importForm.ts";
import { startFailure } from "../src/screens/kiem-tra/startError.ts";
import { failureKey } from "../src/ui/failureKey.ts";

const password = () => randomBytes(12).toString("base64url");
const failure = (code: ErrorCode, message = "lời của agent") => new IpcFailure({ code, message });
const form = (f: Partial<ImportForm> = {}): ImportForm => ({
  dir: "E:\\TransferOS\\0123456789abcdef",
  baseDir: "",
  askPassword: false,
  password: "",
  ...f,
});
/** Text of a dotted key in vi.json, so a key that is not there fails here too. */
const text = (key: string) => {
  const v = key.split(".").reduce<unknown>((n, k) => (n as Record<string, unknown>)?.[k], vi);
  assert.equal(typeof v, "string", `${key} in vi.json`);
  return v as string;
};

test("import_from sends base_dir only once the agent asked for it, and the password only when asked", () => {
  const p = password();
  assert.deepEqual(importCall(form({ baseDir: " E:\\Khac\\fedcba9876543210 " }), null), {
    method: "import_from",
    params: { dir: "E:\\TransferOS\\0123456789abcdef" },
  });
  const picked = form({ baseDir: " E:\\Khac\\fedcba9876543210 ", askPassword: true, password: p });
  assert.deepEqual(importCall(picked, "missing"), {
    method: "import_from",
    params: { dir: "E:\\TransferOS\\0123456789abcdef", base_dir: "E:\\Khac\\fedcba9876543210", password: p },
  });
  // Asked, but nothing picked (after `base_mismatch` the agent may look beside the package again): no base_dir.
  assert.ok(!("base_dir" in importCall(form({ baseDir: "  " }), "mismatch").params));
});

test("after a base error the screen asks for the pre-sync folder and a password typed again", () => {
  const asks = (askPassword: boolean, askBase: string | null) => ({ askPassword, askBase, locked: false });
  assert.deepEqual(importNext(failure("base_missing"), true), asks(true, "missing"));
  assert.deepEqual(importNext(failure("base_mismatch"), false), asks(false, "mismatch"));
  assert.deepEqual(importNext(failure("password_required"), false), asks(true, null));
  // Too many wrong passwords (the package's or its pre-sync's): the agent says `invalid_state`.
  assert.equal(importNext(failure("invalid_state"), true).locked, true);
  assert.equal(importNext(failure("invalid_state"), false).locked, false, "no password typed: another state");
  assert.equal(importNext(new Error("x"), false).askBase, null);

  // The field is emptied before each call, so a retry cannot go until the password is typed again.
  assert.equal(importReady(form({ askPassword: true, password: "" }), "mismatch", false), false);
  assert.equal(importReady(form({ askPassword: true, password: password() }), "mismatch", false), true);
  // None beside it: the folder must be picked; after a mismatch the agent may look beside it again.
  assert.equal(importReady(form({ baseDir: " " }), "missing", false), false);
  assert.equal(importReady(form({ baseDir: "E:\\Khac\\fedcba9876543210" }), "missing", false), true);
  assert.equal(importReady(form(), "mismatch", false), true);
  assert.equal(importReady(form({ askPassword: true, password: password() }), null, true), false, "locked");
});

test("base errors: network words by default, the drive's own words for import and hand-over export", () => {
  for (const code of ["base_missing", "base_mismatch", "base_already_applied"] as const) {
    assert.equal(failureKey(code), `package.error.${code}`, "older callers keep the network words");
    assert.equal(failureKey(code, "network"), `package.error.${code}`);
  }
  assert.equal(failureKey("base_missing", "drive-import"), "import.base.missing");
  assert.equal(failureKey("base_mismatch", "drive-import"), "import.base.mismatch");
  assert.equal(failureKey("base_already_applied", "drive-import"), "package.error.base_already_applied");
  for (const code of ["password_required", "wrong_password", "base_missing", "base_mismatch"] as const)
    assert.equal(failureKey(code, "drive-export"), `export.baseError.${code}`);
  // Everything else is the agent's own Vietnamese (TOO_MANY_WRONG is `invalid_state`, with its fix in the words).
  for (const where of ["network", "drive-import", "drive-export"] as const) {
    assert.equal(failureKey("invalid_state", where), null);
    assert.equal(failureKey("failed", where), null);
  }
  assert.equal(failureKey("password_required", "drive-import"), null);
  assert.equal(failureKey("wrong_password", "network"), null);

  // Every key exists, never names a folder, and says how to fix it.
  const keys = (["network", "drive-import", "drive-export"] as const).flatMap((w) =>
    (["base_missing", "base_mismatch", "base_already_applied", "password_required", "wrong_password"] as const)
      .map((c) => failureKey(c, w))
      .filter((k) => k !== null),
  );
  for (const k of keys) assert.doesNotMatch(text(k), /[A-Z]:\\/, k);
  assert.match(text("import.base.passwordAgain"), /[Nn]hập lại mật khẩu/);
});

test("Kiểm tra trước: base_already_applied by kind of package, a changed drive offers Mở lại gói", () => {
  const applied = failure("base_already_applied");
  const says = (key: string | null, reopen: boolean) => ({ key, reopen });
  assert.deepEqual(startFailure(applied, true, "drive"), says("preflight.startError.baseApplied", false));
  assert.deepEqual(startFailure(applied, false, "drive"), says("preflight.startError.consumedAsBase", false));
  assert.notEqual(text("preflight.startError.baseApplied"), text("preflight.startError.consumedAsBase"));

  for (const code of ["base_mismatch", "base_missing"] as const) {
    assert.deepEqual(startFailure(failure(code), true, "drive"), { key: "preflight.startError.changed", reopen: true });
    assert.equal(startFailure(failure(code), true, "network").reopen, false, "nothing to reopen from the network");
  }
  // `failed`: the agent's words (a package changed on the drive, or state.json busy: start again by hand).
  assert.deepEqual(startFailure(failure("failed"), true, "drive"), { key: null, reopen: true });
  assert.deepEqual(startFailure(failure("failed"), false, "network"), { key: null, reopen: false });
  assert.deepEqual(startFailure(failure("invalid_state"), true, "drive"), { key: null, reopen: false });
  assert.deepEqual(startFailure(new Error("x"), true, "drive"), { key: null, reopen: false });
});

/** New machine, Chào mừng: the next package is a hand-over on the drive. */
function handover(drive: { beside: boolean; basePassword?: string }, password?: string) {
  const b = mockBackend({ tick: 0, steps: 1 });
  b.nextPackage({ base: "FEDCBA9876543210", drive, ...(password !== undefined && { password }) });
  const go = (params: { base_dir?: string; password?: string }) =>
    b.call({ method: "import_from", params: { dir: "E:\\TransferOS\\0123456789abcdef", ...params } });
  return { b, go };
}
const failsWith = (code: string, message?: string) => (e: unknown) =>
  e instanceof IpcFailure && e.code === code && (message === undefined || e.message === message);

test("mock: the pre-sync is found beside the package, or picked by a folder named after it", async () => {
  const beside = handover({ beside: true });
  assert.deepEqual(await beside.go({}), { type: "ok" });

  const away = handover({ beside: false });
  await assert.rejects(away.go({}), failsWith("base_missing"));
  await assert.rejects(away.go({ base_dir: "E:\\Khac\\1111111111111111" }), failsWith("base_mismatch"));
  assert.deepEqual(await away.go({ base_dir: "E:\\Khac\\fedcba9876543210\\" }), { type: "ok" });
  assert.deepEqual(
    away.b.imports().map((i) => i.base_dir),
    [null, "E:\\Khac\\1111111111111111", "E:\\Khac\\fedcba9876543210\\"],
  );
});

test("mock: in the agent's order, the package's password, then the pre-sync's count, folder and password", async () => {
  const p = password();
  const { b, go } = handover({ beside: true, basePassword: password() }, p);
  await assert.rejects(go({}), failsWith("password_required", AGENT_TEXT.passwordRequired));
  await assert.rejects(go({ password: password() }), failsWith("wrong_password", AGENT_TEXT.wrongPassword));
  // The package opens, its pre-sync was written with another password: `base_mismatch`, counted for the pre-sync.
  for (let i = 0; i < 3; i++) await assert.rejects(go({ password: p }), failsWith("base_mismatch"));
  await assert.rejects(go({ password: p }), failsWith("invalid_state", AGENT_TEXT.tooManyWrong));
  assert.ok(b.imports().every((i) => !("password" in i)), "the mock keeps no password");

  // A pre-sync written with the same password opens with it, and clears its count.
  const same = handover({ beside: true, basePassword: p }, p);
  assert.deepEqual(await same.go({ password: p }), { type: "ok" });
});

test("mock: the new machine's start is refused once, like the agent's, then goes by hand", async () => {
  const b = mockBackend({ tick: 0, steps: 1 });
  b.nextPackage({ base: "fedcba9876543210", drive: { beside: true } });
  const ready = new Promise<string>((done) =>
    b.onEvent((e) => e.event === "package_ready" && done(e.data.package_id)),
  );
  await b.call({ method: "import_from", params: { dir: "E:\\TransferOS\\0123456789abcdef" } });
  const plan: Plan = {
    package_id: await ready,
    selected: MANIFEST.items.filter((i) => i.kind.type === "file").map((i) => i.id).slice(0, 1),
    user_map: [],
    apps: [],
    on_conflict: "keep_both",
  };
  assert.deepEqual(await b.call({ method: "set_plan", params: { plan } }), { type: "ok" });
  b.failNext("start", "base_mismatch");
  await assert.rejects(b.call({ method: "start", params: null }), failsWith("base_mismatch"));
  assert.deepEqual(await b.call({ method: "start", params: null }), { type: "ok" }, "no retry by itself");
});

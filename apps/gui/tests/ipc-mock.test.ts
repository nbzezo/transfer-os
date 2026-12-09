// Mock agent behaves like tos-agent for the screens: replies, errors and event order. Run: npm test
import { test } from "node:test";
import assert from "node:assert/strict";
import { mockBackend } from "../src/ipc/mock.ts";
import { MANIFEST } from "../src/ipc/mock-data.ts";
import { IpcFailure, PROTOCOL } from "../src/ipc/core.ts";
import { readFileSync } from "node:fs";
import type { Event, Plan } from "../src/ipc/types";

const STEPS = 3;

function setup() {
  const b = mockBackend({ tick: 0, steps: STEPS });
  const events: Event[] = [];
  b.onEvent((e) => events.push(e));
  return { b, events };
}

/** Wait until an event matches (mock timers use tick 0). */
async function until(events: Event[], ok: (e: Event) => boolean) {
  for (let i = 0; i < 500 && !events.some(ok); i++) await new Promise((r) => setTimeout(r, 0));
  assert.ok(events.some(ok), "event never came");
}

const plan = (selected: number[]): Plan => ({
  package_id: "p1",
  selected,
  user_map: [],
  apps: [],
  on_conflict: "keep_both",
});

const failsWith = (code: string) => (e: unknown) => e instanceof IpcFailure && e.code === code;

test("PROTOCOL matches tos_ipc::PROTOCOL_VERSION", () => {
  const rust = readFileSync(new URL("../../../crates/tos-ipc/src/lib.rs", import.meta.url), "utf8");
  assert.equal(Number(/PROTOCOL_VERSION: u32 = (\d+);/.exec(rust)?.[1]), PROTOCOL);
});

test("hello and ping", async () => {
  const { b } = setup();
  assert.deepEqual(await b.call({ method: "hello", params: { protocol: 1 } }), {
    type: "hello",
    value: { protocol: 1, elevated: true },
  });
  await assert.rejects(b.call({ method: "hello", params: { protocol: 2 } }), failsWith("protocol_mismatch"));
  assert.deepEqual(await b.call({ method: "ping" }), { type: "pong" });
});

test("scan reports progress then returns the manifest", async () => {
  const { b, events } = setup();
  const reply = await b.call({ method: "scan", params: {} });
  assert.deepEqual(reply, { type: "manifest", value: MANIFEST });
  assert.ok(events.length > 1 && events.every((e) => e.event === "progress" && e.data.phase === "scanning"));
});

/** New machine with a package open, like after `package_ready` (ADR 0011 mục 2). */
async function opened() {
  const s = setup();
  s.b.deliver();
  await until(s.events, (e) => e.event === "package_ready");
  const ready = s.events.find((e) => e.event === "package_ready")!;
  const id = ready.event === "package_ready" ? ready.data.package_id : "";
  return { ...s, id };
}

test("start needs a valid plan", async () => {
  const { b } = setup();
  await assert.rejects(b.call({ method: "start" }), failsWith("invalid_state"));
  await assert.rejects(b.call({ method: "set_plan", params: { plan: plan([]) } }), failsWith("invalid_state"));
  const { b: t, id } = await opened();
  await assert.rejects(
    t.call({ method: "set_plan", params: { plan: { ...plan([9999]), package_id: id } } }),
    failsWith("bad_request"),
  );
  await assert.rejects(
    t.call({ method: "set_plan", params: { plan: plan([]) } }),
    failsWith("bad_request"),
    "other id",
  );
});

test("old machine: set_plan takes no user map, start sends in source bytes, then package_sent", async () => {
  const { b, events } = setup();
  const m = await b.call({ method: "scan", params: {} });
  const id = m.type === "manifest" ? m.value.package_id : "";
  const files = MANIFEST.items.filter((i) => i.kind.type === "file");
  const mapped = {
    ...plan(files.map((i) => i.id)),
    package_id: id,
    user_map: [{ source: "S-1", target_account: "x" }],
  };
  await assert.rejects(b.call({ method: "set_plan", params: { plan: mapped } }), failsWith("bad_request"));
  await b.call({ method: "set_plan", params: { plan: { ...mapped, user_map: [] } } });
  await assert.rejects(b.call({ method: "target_info" }), failsWith("invalid_state"), "not paired yet");
  await assert.rejects(b.call({ method: "start" }), failsWith("invalid_state"), "not paired yet");

  await b.call({ method: "pair", params: { role: "source" } });
  await b.call({ method: "confirm_code", params: { matches: true } });
  await until(events, (e) => e.event === "paired");
  assert.equal((await b.call({ method: "target_info" })).type, "target_info", "the new machine's free space");
  events.length = 0;
  await b.call({ method: "start" });
  await assert.rejects(b.call({ method: "set_plan", params: { plan: { ...mapped, user_map: [] } } }));
  await until(events, (e) => e.event === "package_sent");
  const progress = events.flatMap((e) => (e.event === "progress" ? [e.data] : []));
  assert.deepEqual([...new Set(progress.map((p) => p.phase))], ["snapshot", "transferring"]);
  const total = files.reduce((n, i) => n + (i.kind.type === "file" ? i.kind.size : 0), 0);
  assert.equal(progress.at(-1)!.done_bytes, total);
  assert.deepEqual(events.at(-1), { event: "package_sent", data: { package_id: id } });

  const again = await b.call({ method: "scan", params: {} });
  assert.ok(again.type === "manifest" && again.value.package_id !== id, "a new scan is a new package");
});

test("new machine: progress while receiving, one package_ready, then get_manifest by its id", async () => {
  const { b, events } = setup();
  await b.call({ method: "pair", params: { role: "target" } });
  await until(events, (e) => e.event === "pairing_code");
  await b.call({ method: "confirm_code", params: { matches: true } });
  await until(events, (e) => e.event === "package_ready");
  const order = events.map((e) => e.event).filter((e, i, a) => e !== a[i - 1]);
  assert.deepEqual(order, ["pairing_code", "paired", "progress", "package_ready"]);
  const progress = events.flatMap((e) => (e.event === "progress" ? [e.data] : []));
  assert.ok(progress.every((p) => p.phase === "transferring"));
  const ready = events.at(-1)!;
  assert.ok(ready.event === "package_ready");
  if (ready.event !== "package_ready") return;
  assert.equal(progress.at(-1)!.done_bytes, ready.data.total_bytes, "same unit on both ends");
  assert.equal(ready.data.source.hostname, MANIFEST.source.hostname);

  const m = await b.call({ method: "get_manifest", params: { package_id: ready.data.package_id } });
  assert.ok(m.type === "manifest" && m.value.package_id === ready.data.package_id);
  await assert.rejects(b.call({ method: "get_manifest", params: { package_id: "other" } }), failsWith("invalid_state"));
  await assert.rejects(b.call({ method: "cancel_pair" }), failsWith("invalid_state"), "package already here");
});

test("get_manifest before any package fails", async () => {
  const { b } = setup();
  await assert.rejects(b.call({ method: "get_manifest", params: { package_id: "x" } }), failsWith("invalid_state"));
});

test("import_from answers first, then package_ready; a second import replaces the package", async () => {
  const { b, events } = setup();
  assert.deepEqual(await b.call({ method: "import_from", params: { dir: "E:\\TransferOS" } }), { type: "ok" });
  assert.equal(events.length, 0, "no event before the reply");
  await until(events, (e) => e.event === "package_ready");
  const first = events.at(-1)!;
  await new Promise((r) => setTimeout(r, 2));
  await b.call({ method: "import_from", params: { dir: "E:\\TransferOS" } });
  await until(events, (e) => e.event === "package_ready" && e !== first);
  const ids = events.flatMap((e) => (e.event === "package_ready" ? [e.data.package_id] : []));
  assert.equal(ids.length, 2);
  await assert.rejects(b.call({ method: "get_manifest", params: { package_id: ids[0] } }), failsWith("invalid_state"));
  assert.equal((await b.call({ method: "get_manifest", params: { package_id: ids[1] } })).type, "manifest");
});

test("new machine: set_plan again before start, then applying and verifying until finished", async () => {
  const { b, events, id } = await opened();
  const files = MANIFEST.items.filter((i) => i.kind.type === "file").map((i) => i.id);
  await b.call({ method: "set_plan", params: { plan: { ...plan(files), package_id: id } } });
  await b.call({ method: "set_plan", params: { plan: { ...plan(files.slice(1)), package_id: id } } });
  events.length = 0;
  await b.call({ method: "start" });
  await assert.rejects(b.call({ method: "start" }), failsWith("invalid_state"));
  await assert.rejects(
    b.call({ method: "set_plan", params: { plan: { ...plan(files), package_id: id } } }),
    failsWith("invalid_state"),
  );

  await b.call({ method: "pause" });
  const seen = events.length;
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(events.length, seen, "no progress while paused");
  await b.call({ method: "resume" });
  await until(events, (e) => e.event === "finished");
  const phases = [...new Set(events.flatMap((e) => (e.event === "progress" ? [e.data.phase] : [])))];
  assert.deepEqual(phases, ["applying", "verifying"]);
  assert.deepEqual(events.at(-1), { event: "finished", data: { package_id: id } });
});

test("pairing shows peers, code, then paired", async () => {
  const { b, events } = setup();
  await b.call({ method: "pair", params: { role: "source" } });
  await until(events, (e) => e.event === "pairing_code");
  await b.call({ method: "confirm_code", params: { matches: true } });
  await until(events, (e) => e.event === "paired");
  assert.deepEqual(
    events.map((e) => e.event),
    ["peer_found", "peer_found", "pairing_code", "paired"],
  );
});

test("cancel_pair stops pairing: no code or paired event after it", async () => {
  const { b, events } = setup();
  await b.call({ method: "pair", params: { role: "target" } });
  assert.deepEqual(await b.call({ method: "cancel_pair" }), { type: "ok" });
  assert.deepEqual(await b.call({ method: "cancel_pair" }), { type: "ok" }, "repeatable");
  await new Promise((r) => setTimeout(r, 20));
  assert.deepEqual(events, []);
});

test("preflight has codes and severities like the agent; an error blocks start", async () => {
  const { b, id } = await opened();
  await assert.rejects(b.call({ method: "preflight" }), failsWith("invalid_state"));
  const files = MANIFEST.items.filter((i) => i.kind.type === "file").map((i) => i.id);
  await b.call({
    method: "set_plan",
    params: {
      plan: { ...plan(files), package_id: id, apps: MANIFEST.apps.map((a) => ({ app: a.id, strategy: a.strategy })) },
    },
  });
  const r = await b.call({ method: "preflight" });
  assert.equal(r.type, "preflight");
  const checks = r.type === "preflight" ? r.value.checks : [];
  const sev = ["error", "warning", "info", "ok"];
  assert.deepEqual(
    checks.map((c) => sev.indexOf(c.severity)),
    checks.map((c) => sev.indexOf(c.severity)).sort(),
    "sorted error → ok",
  );
  assert.deepEqual(
    checks.map((c) => [c.code, c.severity]),
    [
      ["wholesale", "warning"],
      ["antivirus", "warning"],
      ["license", "info"],
      ["low_space", "ok"],
      ["admin", "ok"],
      ["windows_version", "ok"],
    ],
  );

  b.setFree(1024 ** 3);
  const low = await b.call({ method: "preflight" });
  assert.ok(
    low.type === "preflight" && low.value.checks[0].code === "low_space" && low.value.checks[0].severity === "error",
  );
  await assert.rejects(b.call({ method: "start" }), failsWith("invalid_state"));
});

test("target_info maps every root to a drive that exists", async () => {
  const { b } = setup();
  const r = await b.call({ method: "target_info" });
  assert.equal(r.type, "target_info");
  if (r.type !== "target_info") return;
  const letters = r.value.drives.map((d) => d.letter);
  for (const d of [r.value.profiles_drive, r.value.program_files_drive, r.value.journal_drive])
    assert.ok(letters.includes(d));
});

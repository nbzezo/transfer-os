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

test("start needs a valid plan", async () => {
  const { b } = setup();
  await assert.rejects(b.call({ method: "start" }), failsWith("invalid_state"));
  await assert.rejects(b.call({ method: "set_plan", params: { plan: plan([9999]) } }), failsWith("bad_request"));
});

test("transfer runs its phases in order, pauses, resumes and finishes", async () => {
  const { b, events } = setup();
  const files = MANIFEST.items.filter((i) => i.kind.type === "file");
  await b.call({ method: "set_plan", params: { plan: plan(files.map((i) => i.id)) } });
  await b.call({ method: "start" });
  await assert.rejects(b.call({ method: "start" }), failsWith("invalid_state"));

  await b.call({ method: "pause" });
  const seen = events.length;
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(events.length, seen, "no progress while paused");
  await b.call({ method: "resume" });
  await until(events, (e) => e.event === "finished");

  const progress = events.flatMap((e) => (e.event === "progress" ? [e.data] : []));
  const phases = [...new Set(progress.map((p) => p.phase))];
  assert.deepEqual(phases, ["snapshot", "transferring", "applying", "verifying"]);
  const total = files.reduce((n, i) => n + (i.kind.type === "file" ? i.kind.size : 0), 0);
  const last = progress.at(-1)!;
  assert.equal(last.done_bytes, total);
  assert.equal(last.total_bytes, total);
  assert.deepEqual(events.at(-1), { event: "finished", data: { package_id: "p1" } });
  await assert.rejects(b.call({ method: "pause" }), failsWith("invalid_state"));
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

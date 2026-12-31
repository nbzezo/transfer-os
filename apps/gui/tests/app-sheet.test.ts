// App sheet on Chọn and app rows on Đang chuyển (P4-10, ADR 0013 mục 1, 3). Run: npm test
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { MANIFEST } from "../src/ipc/mock-data.ts";
import type { AppOutcome, AppRecord, AppState, Manifest } from "../src/ipc/types.ts";
import {
  buildPlan,
  initial,
  optIn,
  partFlags,
  wingetUnverified,
  withBulk,
  withIds,
  withStrategy,
} from "../src/screens/chon/model.ts";
import { appRows, appStateText, withAppState } from "../src/screens/dang-chuyen/apps.ts";

const vi = JSON.parse(readFileSync(new URL("../src/i18n/vi.json", import.meta.url), "utf8"));
const text = (key: string) => key.split(".").reduce((node, k) => node?.[k], vi);

const git = MANIFEST.apps.find((a) => a.name === "Git")!;
const zalo = MANIFEST.apps.find((a) => a.name === "Zalo")!;
const [config, credentials, guessedDir, ssh] = git.components;

test("the mock app has a plain, a sensitive, a guessed and a guessed-and-sensitive part, and notes", () => {
  assert.deepEqual(partFlags(git, config), { guessed: false, sensitive: false });
  assert.deepEqual(partFlags(git, credentials), { guessed: false, sensitive: true });
  assert.deepEqual(partFlags(git, guessedDir), { guessed: true, sensitive: false });
  assert.deepEqual(partFlags(git, ssh), { guessed: true, sensitive: true });
  assert.ok(git.notes!.length > 0);
});

test("case 5–7: guessed and sensitive parts start unticked, the others ticked", () => {
  const s = initial(MANIFEST);
  assert.ok(s.selected.has(config), "plain part of a moving app");
  assert.ok(!s.selected.has(guessedDir), "guessed");
  assert.ok(!s.selected.has(credentials), "sensitive");
  assert.ok(!s.selected.has(ssh), "guessed and sensitive");
  assert.deepEqual([...optIn(MANIFEST)].sort(), [credentials, guessedDir, ssh].sort());
  const plan = buildPlan(MANIFEST, "source", s);
  assert.ok(plan.selected.includes(config));
  assert.ok(![credentials, guessedDir, ssh].some((id) => plan.selected.includes(id)), "not in the default plan");
});

test("case 5–6: an opt-in part of any app is unticked, also on the new machine's default", () => {
  // Same part listed plainly by another app: still opt-in, a default never ticks it.
  const other: AppRecord = { ...zalo, id: 99, components: [credentials], guessed: [], sensitive: [] };
  const m: Manifest = { ...MANIFEST, apps: [...MANIFEST.apps, other] };
  assert.ok(!initial(m).selected.has(credentials));
});

test("case 8: each part can be ticked and unticked, and the plan follows", () => {
  const s = initial(MANIFEST);
  let selected = withIds(s.selected, [credentials, ssh], true);
  let plan = buildPlan(MANIFEST, "target", { ...s, selected });
  assert.ok(plan.selected.includes(credentials) && plan.selected.includes(ssh));
  assert.ok(!plan.selected.includes(guessedDir));
  selected = withIds(selected, [config, credentials], false);
  plan = buildPlan(MANIFEST, "target", { ...s, selected });
  assert.ok(!plan.selected.includes(config) && !plan.selected.includes(credentials));
  assert.ok(plan.selected.includes(ssh));
});

test("case 8: a bulk tick (a user's items) leaves opt-in parts alone; unticking takes them all out", () => {
  const off = optIn(MANIFEST);
  const ids = git.components;
  const on = withBulk(new Set<number>(), ids, true, off);
  assert.deepEqual([...on], [config]);
  const all = withBulk(new Set(ids), ids, false, off);
  assert.deepEqual([...all], []);
});

test("case 9: an app left behind unticks its parts; moved again, opt-in parts stay unticked", () => {
  const s = initial(MANIFEST);
  const ticked = withIds(s.selected, [credentials], true); // the user trusted the new machine with it
  const skipped = withStrategy(MANIFEST, { selected: ticked, strategies: s.strategies }, git, "skip");
  assert.equal(skipped.strategies[git.id], "skip");
  assert.ok(!git.components.some((id) => skipped.selected.has(id)), "all parts out");
  assert.ok(!buildPlan(MANIFEST, "source", { ...s, ...skipped }).selected.some((id) => git.components.includes(id)));

  const back = withStrategy(MANIFEST, skipped, git, "copy_whole");
  assert.equal(back.strategies[git.id], "copy_whole");
  assert.ok(back.selected.has(config), "plain part back in");
  assert.ok(![credentials, guessedDir, ssh].some((id) => back.selected.has(id)), "opt-in parts not ticked again");
});

test("case 9: switching between two moving strategies touches no part", () => {
  const s = initial(MANIFEST);
  const ticked = withIds(s.selected, [ssh], true);
  const r = withStrategy(MANIFEST, { selected: ticked, strategies: s.strategies }, git, "reinstall");
  assert.deepEqual([...r.selected].sort(), [...ticked].sort());
});

test("case 10: a winget id without a match, or below the threshold, is unverified", () => {
  assert.equal(wingetUnverified(git), true, "fuzzy 60");
  assert.equal(wingetUnverified(zalo), false, "rule 100");
  assert.equal(wingetUnverified({ ...zalo, winget_match: undefined }), true, "old package: id without match");
  assert.equal(wingetUnverified({ ...zalo, winget_match: null }), true, "id without match");
  assert.equal(wingetUnverified({ ...zalo, winget_match: { how: "rule", confidence: 100 } }), false);
  assert.equal(wingetUnverified({ ...zalo, winget_match: { how: "map", confidence: 80 } }), false, "threshold");
  assert.equal(wingetUnverified({ ...zalo, winget_match: { how: "catalog", confidence: 79 } }), true);
  // The agent refuses a fuzzy match at the threshold (tos-model); the sheet still never calls one verified.
  assert.equal(wingetUnverified({ ...zalo, winget_match: { how: "fuzzy", confidence: 95 } }), true, "fuzzy");
  assert.equal(wingetUnverified({ ...zalo, winget_match: { how: "rule", confidence: 101 } }), true, "over 100");
  assert.equal(wingetUnverified({ ...zalo, winget_id: null, winget_match: null }), false, "no id, nothing to show");
});

test("case 12: an old package without guessed, sensitive, notes or blocks reads like before", () => {
  const old: AppRecord = {
    id: 1,
    name: "Zalo",
    sources: ["uninstall_key"],
    winget_id: "VNG.ZaloPC",
    tier: "green",
    reasons: [],
    strategy: "reinstall",
    components: zalo.components,
  };
  const m: Manifest = { ...MANIFEST, apps: [old] };
  assert.deepEqual([...optIn(m)], []);
  assert.deepEqual(partFlags(old, zalo.components[0]), { guessed: false, sensitive: false });
  assert.ok(initial(m).selected.has(zalo.components[0]));
  const back = withStrategy(m, withStrategy(m, initial(m), old, "skip"), old, "reinstall");
  assert.ok(back.selected.has(zalo.components[0]));
});

const STATES: AppState[] = [
  { state: "installing", attempt: 1 },
  { state: "installing", attempt: 3 },
  { state: "applying" },
  { state: "checking" },
  ...(
    [
      "installed",
      "installed_reboot_required",
      "already_installed",
      "failed",
      "uncertain",
      "manual",
      "skipped",
      "copied",
      "copied_partly",
    ] satisfies AppOutcome[]
  ).map((outcome): AppState => ({ state: "done", outcome })),
];

test("case 11: every AppState variant has its own Vietnamese text", () => {
  const seen = new Set<string>();
  for (const s of STATES) {
    const { key, vars } = appStateText(s);
    const str = text(key);
    assert.equal(typeof str, "string", `${key} in vi.json`);
    seen.add(key);
    if (vars) assert.match(str, /\{n\}/, `${key} shows the attempt`);
  }
  assert.equal(seen.size, STATES.length, "no two states share a text");
  assert.deepEqual(appStateText({ state: "installing", attempt: 2 }).vars, { n: 2 });
  assert.equal(appStateText({ state: "done", outcome: "failed" }).tone, "warn");
  assert.equal(appStateText({ state: "done", outcome: "installed" }).tone, "ok");
});

test("case 11: a newer event replaces the older; apps the package does not have are left out", () => {
  let s = withAppState(new Map(), git.id, { state: "applying" });
  s = withAppState(s, zalo.id, { state: "installing", attempt: 1 });
  s = withAppState(s, 404, { state: "applying" });
  s = withAppState(s, zalo.id, { state: "done", outcome: "installed" });
  const rows = appRows(MANIFEST, s);
  assert.deepEqual(
    rows.map((r) => [r.app.name, r.state]),
    [
      ["Zalo", { state: "done", outcome: "installed" }],
      ["Git", { state: "applying" }],
    ],
    "package order, latest state, no unknown app",
  );
  assert.deepEqual(appRows(undefined, s), [], "no rows before the package is read");
});

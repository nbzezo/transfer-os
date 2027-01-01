// Chọn: install tree of an app moved whole (ADR 0014 mục 8 bước 3). Run: npm test
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { TREE_MANIFEST } from "../src/ipc/mock-data.ts";
import { MOCK_TREE_REFUSED, mockInstallTrees } from "../src/ipc/mock.ts";
import type { AppRecord, Manifest } from "../src/ipc/types.ts";
import {
  buildPlan,
  incompleteTrees,
  initial,
  lockedParts,
  NO_TREES,
  TreeIncomplete,
  treeRefusal,
  treesOf,
  withBulk,
  withIdsKept,
  withStrategy,
  type Trees,
} from "../src/screens/chon/model.ts";

const vi = JSON.parse(readFileSync(new URL("../src/i18n/vi.json", import.meta.url), "utf8"));
const text = (key: string) => key.split(".").reduce((node, k) => node?.[k], vi);

const m = TREE_MANIFEST;
const misa = m.apps.find((a) => a.name === "MISA SME 2023")!;
const git = m.apps.find((a) => a.name === "Git")!;
const trees: Trees = treesOf(mockInstallTrees(m));
const [folder, exe, licence] = misa.components;

const choice = (s: ReturnType<typeof initial>) => ({ selected: s.selected, strategies: s.strategies, targets: {} });
const plan = (s: ReturnType<typeof initial>) => buildPlan(m, "source", choice(s), trees);

test("the sample: MISA's tree is its folder, exe and a sensitive licence key; Git's install folder holds nothing", () => {
  assert.deepEqual(trees.get(misa.id)?.items, [folder, exe, licence]);
  assert.deepEqual(trees.get(misa.id)?.parents, [
    [exe, [folder]],
    [licence, [folder]],
  ]);
  assert.deepEqual(misa.sensitive, [licence]);
  assert.deepEqual(trees.get(git.id)?.items, []);
});

test("by default the tree is ticked but the sensitive item, so the choice waits for MISA", () => {
  const s = initial(m, trees);
  assert.ok(s.selected.has(folder) && s.selected.has(exe));
  assert.ok(!s.selected.has(licence), "sensitive items are never ticked for the user");
  assert.deepEqual(
    incompleteTrees(m, s, trees).map((x) => [x.app.name, x.missing]),
    [["MISA SME 2023", [licence]]],
  );
  assert.throws(
    () => plan(s),
    (e) => e instanceof TreeIncomplete && e.apps.join() === "MISA SME 2023",
  );
});

test("ticking the sensitive item by hand lets the choice through, with the whole tree", () => {
  const s = initial(m, trees);
  const ticked = { ...s, selected: withIdsKept(s.selected, [licence], true, lockedParts(m, s.strategies, trees)) };
  assert.deepEqual(incompleteTrees(m, ticked, trees), []);
  const p = plan(ticked);
  for (const id of [folder, exe, licence]) assert.ok(p.selected.includes(id));
});

test("the other items of the tree cannot be unticked, one by one or in bulk; the sensitive one can", () => {
  const s = initial(m, trees);
  const locked = lockedParts(m, s.strategies, trees);
  assert.deepEqual([...locked].sort(), [folder, exe].sort());
  const all = withIdsKept(s.selected, [licence], true, locked);
  const off = withIdsKept(all, [folder, exe, licence], false, locked);
  assert.ok(off.has(folder) && off.has(exe));
  assert.ok(!off.has(licence));
  const bulk = withBulk(all, [folder, exe, licence], false, new Set(), locked);
  assert.ok(bulk.has(folder) && bulk.has(exe) && !bulk.has(licence));
});

test("moved another way, the app's tree is free and the choice goes through; its items stay as they were", () => {
  const s = initial(m, trees);
  for (const to of ["reinstall", "manual_only", "skip"] as const) {
    if (to === "reinstall" && !misa.winget_id) continue;
    const next = withStrategy(m, s, misa, to, trees);
    assert.deepEqual(incompleteTrees(m, next, trees), [], to);
    assert.deepEqual(lockedParts(m, next.strategies, trees).size, 0, to);
    assert.doesNotThrow(() => plan({ ...s, ...next }), to);
  }
  // Reinstall keeps the app's parts ticked as before (Git: winget id, no tree items).
  const r = withStrategy(m, s, git, "reinstall", trees);
  for (const id of git.components) assert.equal(r.selected.has(id), s.selected.has(id), `Git part ${id}`);
});

test("moved whole again, the tree is ticked back but the sensitive item is not", () => {
  const s = initial(m, trees);
  const ticked = withIdsKept(s.selected, [licence], true, new Set());
  const away = withStrategy(m, { ...s, selected: ticked }, misa, "skip", trees);
  assert.ok(!away.selected.has(folder) && !away.selected.has(exe) && !away.selected.has(licence));
  const back = withStrategy(m, away, misa, "copy_whole", trees);
  assert.ok(back.selected.has(folder) && back.selected.has(exe));
  assert.ok(!back.selected.has(licence));
  assert.deepEqual(
    incompleteTrees(m, back, trees).map((x) => x.missing),
    [[licence]],
  );
});

test("moving another app whole does not tick a tree of an app moved some other way", () => {
  const s = initial(m, trees);
  const skipped = withStrategy(m, s, misa, "skip", trees);
  const gitBack = withStrategy(m, withStrategy(m, skipped, git, "skip", trees), git, "copy_whole", trees);
  assert.ok(!gitBack.selected.has(folder) && !gitBack.selected.has(exe));
});

test("a guessed item in the tree is locked like any other; only sensitive ones wait for the user", () => {
  const guessed: Manifest = {
    ...m,
    apps: m.apps.map((a): AppRecord => (a.id === misa.id ? { ...a, guessed: [exe] } : a)),
  };
  const s = initial(guessed, trees);
  assert.ok(s.selected.has(exe));
  assert.ok(lockedParts(guessed, s.strategies, trees).has(exe));
  // Moved away and back: the guessed exe is ticked again with the tree, not left out as an opt-in part.
  const app = guessed.apps.find((a) => a.id === misa.id)!;
  const back = withStrategy(guessed, withStrategy(guessed, s, app, "skip", trees), app, "copy_whole", trees);
  assert.ok(back.selected.has(exe));
});

/** `m` where MISA's exe and licence key belong to Zalo instead (still in MISA's install tree). */
const shared: Manifest = {
  ...m,
  apps: m.apps.map((a): AppRecord =>
    a.id === misa.id
      ? { ...a, components: [folder] }
      : a.name === "Zalo"
        ? { ...a, components: [...a.components, exe, licence], sensitive: [licence] }
        : a,
  ),
};
const zaloShared = shared.apps.find((a) => a.name === "Zalo")!;

test("another app that stops moving never takes out an item of a tree moved whole, ticked by hand or locked", () => {
  const s = initial(shared, trees);
  assert.ok(s.selected.has(exe) && !s.selected.has(licence));
  const ticked = { ...s, selected: withIdsKept(s.selected, [licence], true, new Set()) };
  for (const to of ["skip", "manual_only"] as const) {
    const next = withStrategy(shared, ticked, zaloShared, to, trees);
    assert.ok(next.selected.has(exe), `${to}: locked exe stays`);
    assert.ok(next.selected.has(licence), `${to}: hand-ticked licence stays`);
    assert.deepEqual(incompleteTrees(shared, next, trees), [], to);
  }
  // Not ticked by hand: it stays out, and MISA keeps waiting for it.
  const next = withStrategy(shared, s, zaloShared, "skip", trees);
  assert.ok(next.selected.has(exe) && !next.selected.has(licence));
  assert.deepEqual(
    incompleteTrees(shared, next, trees).map((x) => x.missing),
    [[licence]],
  );
});

test("a sensitive folder of the tree is kept by a ticked item below it, as narrowed keeps it", () => {
  const folderSensitive: Manifest = {
    ...m,
    apps: m.apps.map((a): AppRecord => (a.id === misa.id ? { ...a, sensitive: [folder] } : a)),
  };
  const s = initial(folderSensitive, trees);
  assert.ok(!s.selected.has(folder), "never ticked for the user");
  assert.ok(s.selected.has(exe) && s.selected.has(licence));
  assert.deepEqual(incompleteTrees(folderSensitive, s, trees), []);
  assert.doesNotThrow(() => buildPlan(folderSensitive, "source", choice(s), trees));
  // With nothing below it ticked, the folder is missing like any other item.
  const bare = new Set([...s.selected].filter((id) => id !== exe && id !== licence));
  assert.deepEqual(
    incompleteTrees(folderSensitive, { ...s, selected: bare }, trees).map((x) => x.missing),
    [[folder, exe, licence]],
  );
});

test("a ticked item out of the tree keeps the tree folders src-tauri lists for it (loose and lower case differ)", () => {
  // src-tauri: the out-of-tree file `outside` keeps the sensitive folder of MISA's tree, as narrowed does.
  const outside = Math.max(...m.items.map((i) => i.id)) + 1;
  const sensitiveFolder: Manifest = {
    ...m,
    apps: m.apps.map((a): AppRecord => (a.id === misa.id ? { ...a, sensitive: [folder, licence] } : a)),
  };
  const t = treesOf([{ app: misa.id, items: [folder, exe, licence], parents: [[outside, [folder]]] }]);
  const s = initial(sensitiveFolder, t);
  const ticked = withIdsKept(s.selected, [licence], true, new Set());
  assert.deepEqual(
    incompleteTrees(sensitiveFolder, { ...s, selected: ticked }, t).map((x) => x.missing),
    [[folder]],
  );
  const withOutside = withIdsKept(ticked, [outside], true, new Set());
  assert.deepEqual(incompleteTrees(sensitiveFolder, { ...s, selected: withOutside }, t), []);
});

test("buildPlan refuses an unticked tree item even when the screen let one through", () => {
  const s = initial(m, trees);
  const broken = { ...s, selected: new Set([...s.selected].filter((id) => id !== exe)) };
  assert.throws(() => buildPlan(m, "target", { ...choice(broken), selected: broken.selected }, trees), TreeIncomplete);
});

test("without trees (an old package, an app with no install folder) nothing changes", () => {
  const s = initial(m, NO_TREES);
  assert.ok(!s.selected.has(licence));
  assert.deepEqual(incompleteTrees(m, s, NO_TREES), []);
  assert.doesNotThrow(() => buildPlan(m, "source", choice(s)));
});

test("the agent's install-tree refusal names the app by the words src-tauri gives; other messages are not it", () => {
  const tail = "tích các mục nhạy cảm trong thư mục cài, hoặc đổi ứng dụng sang cài lại";
  const R = MOCK_TREE_REFUSED;
  assert.equal(treeRefusal(`Lựa chọn không hợp lệ: MISA SME 2023: ${R}; ${tail}`, R), "MISA SME 2023");
  assert.equal(treeRefusal(`Lựa chọn không hợp lệ: A: B: ${R}; ${tail}`, R), "A: B");
  assert.equal(treeRefusal("Lựa chọn không hợp lệ: mục số 4 không có trong lần quét", R), null);
  assert.equal(treeRefusal("Đĩa đầy", R), null);
  // The words come from tos-model, not from here: other words, other match; none, no match.
  assert.equal(treeRefusal("Lựa chọn không hợp lệ: Zalo: thiếu cây", "thiếu cây"), "Zalo");
  assert.equal(treeRefusal(`Lựa chọn không hợp lệ: Zalo: ${R}; ${tail}`, "thiếu cây"), null);
  assert.equal(treeRefusal("Lựa chọn không hợp lệ: Zalo: ", ""), null);
});

test("the words: every key exists and takes its value", () => {
  for (const key of [
    "select.tree.appRow",
    "select.tree.blocked",
    "select.tree.refused",
    "select.tree.unreadable",
    "select.sheet.treeLocked",
    "select.sheet.treeSensitive",
  ])
    assert.equal(typeof text(key), "string", key);
  assert.match(text("select.tree.refused"), /\{app\}/);
  assert.match(text("select.tree.blocked"), /\{apps\}/);
  assert.match(text("select.tree.appRow"), /\{n\}/);
});

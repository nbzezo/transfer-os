// Chọn screen data: grouping, labels and the Plan sent with set_plan. Run: npm test
import { test } from "node:test";
import assert from "node:assert/strict";
import { mockBackend } from "../src/ipc/mock.ts";
import { MANIFEST } from "../src/ipc/mock-data.ts";
import {
  buildPlan,
  groups,
  initial,
  itemLabel,
  leftBehind,
  needByDrive,
  strategyChoices,
  withIds,
} from "../src/screens/chon/model.ts";

const [LAN, MINH] = MANIFEST.users.map((u) => u.sid);
const zalo = MANIFEST.apps.find((a) => a.name === "Zalo")!;

test("groups split files from settings, by group and owner, without app parts", () => {
  const { files, settings } = groups(MANIFEST);
  const docs = files.filter((g) => g.name === "Tài liệu");
  assert.deepEqual(
    docs.map((g) => g.owner),
    [LAN, MINH],
  );
  assert.equal(docs[0].files, 2);
  assert.equal(docs[0].bytes, 2_400_000 + 845_000);
  assert.deepEqual(
    settings.map((g) => g.name),
    ["Wi-Fi", "Máy in", "Biến môi trường"],
  );
  assert.equal(settings[0].owner, null);
  const grouped = [...files, ...settings].flatMap((g) => g.items.map((i) => i.id));
  assert.ok(!grouped.includes(zalo.components[0]), "app parts belong to the app");
  const parts = new Set(MANIFEST.apps.flatMap((a) => a.components));
  assert.equal(grouped.length, MANIFEST.items.length - parts.size);
});

test("labels show real paths and registry keys", () => {
  const label = (group: string) =>
    itemLabel(
      MANIFEST.items.find((i) => i.group === group)!,
      MANIFEST.users,
    );
  assert.equal(label("Ảnh"), "C:\\Users\\lan\\Pictures");
  assert.equal(label("Zalo"), "HKCU\\Software\\Zalo");
  assert.equal(label("Wi-Fi"), "VanPhong-5G");
});

test("default plan moves everything movable but guessed and sensitive parts; the old machine's plan has no user map", async () => {
  const s = initial(MANIFEST);
  const plan = buildPlan(MANIFEST, "source", s);
  assert.equal(plan.package_id, MANIFEST.package_id);
  const optIn = new Set(MANIFEST.apps.flatMap((a) => [...(a.guessed ?? []), ...(a.sensitive ?? [])]));
  assert.ok(optIn.size > 0, "the mock has some");
  assert.deepEqual(
    plan.selected,
    MANIFEST.items.map((i) => i.id).filter((id) => !optIn.has(id)),
  );
  assert.deepEqual(
    plan.apps.map((a) => a.strategy),
    ["reinstall", "copy_whole", "manual_only", "copy_whole"],
  );
  assert.deepEqual(plan.user_map, []);
  const b = mockBackend({ tick: 0 });
  await b.call({ method: "scan", params: {} });
  assert.deepEqual(await b.call({ method: "set_plan", params: { plan } }), { type: "ok" });
});

test("the new machine's plan maps every user its items belong to, and keeps the chosen conflict policy", () => {
  const s = initial(MANIFEST);
  const plan = buildPlan(MANIFEST, "target", { ...s, onConflict: "skip" });
  assert.deepEqual(plan.user_map, [
    { source: LAN, target_account: "lan" },
    { source: MINH, target_account: "minh" },
  ]);
  assert.equal(plan.on_conflict, "skip");
});

test("a user only named by a profile path is mapped too", () => {
  const file = MANIFEST.items.find((i) => i.owner === MINH && i.kind.type === "file")!;
  const m = { ...MANIFEST, items: MANIFEST.items.map((i) => (i.id === file.id ? { ...i, owner: null } : i)) };
  const plan = buildPlan(m, "target", { ...initial(m), selected: new Set([file.id]) });
  assert.deepEqual(
    plan.user_map.map((u) => u.source),
    [MINH],
  );
});

test("unticked user and app drop out of the plan", () => {
  const s = initial(MANIFEST);
  const minhItems = MANIFEST.items.filter((i) => i.owner === MINH).map((i) => i.id);
  const selected = withIds(withIds(s.selected, minhItems, false), zalo.components, false);
  const plan = buildPlan(MANIFEST, "target", {
    selected,
    strategies: { ...s.strategies, [zalo.id]: "skip" },
    targets: { ...s.targets, [LAN]: "  lan.nguyen " },
  });
  assert.deepEqual(plan.user_map, [{ source: LAN, target_account: "lan.nguyen" }]);
  assert.equal(plan.apps.find((a) => a.app === zalo.id)!.strategy, "skip");
  assert.ok(!plan.selected.some((id) => minhItems.includes(id) || zalo.components.includes(id)));
});

test("the new machine may only trim an app's strategy (ADR 0011 table)", () => {
  const [, misa, kaspersky] = MANIFEST.apps;
  assert.deepEqual(strategyChoices(zalo, "target"), ["reinstall", "manual_only", "skip"]);
  assert.deepEqual(strategyChoices(misa, "target"), ["copy_whole", "manual_only", "skip"], "no winget id");
  assert.deepEqual(strategyChoices({ ...misa, winget_id: "MISA.SME" }, "target"), [
    "copy_whole",
    "reinstall",
    "manual_only",
    "skip",
  ]);
  assert.deepEqual(strategyChoices(kaspersky, "target"), ["manual_only", "skip"]);
  assert.deepEqual(strategyChoices({ ...zalo, strategy: "skip" }, "target"), ["skip"]);
  assert.deepEqual(strategyChoices(zalo, "source"), ["reinstall", "skip"]);
  assert.deepEqual(strategyChoices(kaspersky, "source"), ["manual_only"]);
});

test("an app left behind takes out only the parts no moving app shares", () => {
  const shared = { ...MANIFEST.apps[1], components: zalo.components };
  const m = { ...MANIFEST, apps: [zalo, shared] };
  assert.deepEqual(
    [...leftBehind(m, { [zalo.id]: "skip", [shared.id]: "copy_whole" })],
    [],
    "still moved by the other",
  );
  assert.deepEqual([...leftBehind(m, { [zalo.id]: "manual_only", [shared.id]: "skip" })], zalo.components);
});

test("need per target drive: profile files go to the profiles drive", () => {
  const files = MANIFEST.items.filter((i) => i.kind.type === "file");
  const bytes = files.reduce((n, i) => n + (i.kind.type === "file" ? i.kind.size : 0), 0);
  const drive = (letter: string, free_bytes: number) => ({
    letter,
    free_bytes,
    total_bytes: free_bytes,
    removable: false,
  });
  const info = {
    drives: [drive("D", 5)],
    profiles_drive: "D",
    program_files_drive: "C",
    program_files_x86_drive: "C",
    program_data_drive: "C",
    journal_drive: "C",
  };
  assert.deepEqual(needByDrive(MANIFEST, new Set(files.map((i) => i.id)), info), [{ letter: "D", bytes, free: 5 }]);
  assert.deepEqual(needByDrive(MANIFEST, new Set(), info), [], "nothing selected, nothing needed");
  assert.deepEqual(
    needByDrive(MANIFEST, new Set([files[0].id]), { ...info, drives: [] })[0].free,
    null,
    "no such drive",
  );
});

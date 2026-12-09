// Chọn screen data: grouping, labels and the Plan sent with set_plan. Run: npm test
import { test } from "node:test";
import assert from "node:assert/strict";
import { mockBackend } from "../src/ipc/mock.ts";
import { MANIFEST } from "../src/ipc/mock-data.ts";
import { buildPlan, groups, initial, itemLabel, needByDrive, withIds } from "../src/screens/chon/model.ts";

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
  assert.equal(grouped.length, MANIFEST.items.length - zalo.components.length);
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

test("default plan moves everything movable and is accepted by set_plan", async () => {
  const s = initial(MANIFEST);
  const plan = buildPlan(MANIFEST, s.selected, s.apps, s.targets);
  assert.equal(plan.package_id, MANIFEST.package_id);
  assert.deepEqual(
    plan.selected,
    MANIFEST.items.map((i) => i.id),
  );
  assert.deepEqual(
    plan.apps.map((a) => a.strategy),
    ["reinstall", "copy_whole", "manual_only"],
  );
  assert.deepEqual(plan.user_map, [
    { source: LAN, target_account: "lan" },
    { source: MINH, target_account: "minh" },
  ]);
  assert.equal(plan.on_conflict, "keep_both");
  assert.deepEqual(await mockBackend({ tick: 0 }).call({ method: "set_plan", params: { plan } }), { type: "ok" });
});

test("unticked user and app drop out of the plan", () => {
  const s = initial(MANIFEST);
  const minhItems = MANIFEST.items.filter((i) => i.owner === MINH).map((i) => i.id);
  const selected = withIds(withIds(s.selected, minhItems, false), zalo.components, false);
  const plan = buildPlan(MANIFEST, selected, withIds(s.apps, [zalo.id], false), {
    ...s.targets,
    [LAN]: "  lan.nguyen ",
  });
  assert.deepEqual(plan.user_map, [{ source: LAN, target_account: "lan.nguyen" }]);
  assert.equal(plan.apps.find((a) => a.app === zalo.id)!.strategy, "skip");
  assert.ok(!plan.selected.some((id) => minhItems.includes(id) || zalo.components.includes(id)));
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

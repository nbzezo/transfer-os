// The four ways through the wizard by role (ADR 0011 mục 3), and the unencrypted package warning (ADR 0008 §5):
// shown exactly when this machine is about to write a package in the clear. The drive's package is encrypted by
// default now (ADR 0015 mục 7), so the walk sees the warning only on the new machine receiving over the network;
// unticking encryption on the drive is in package.spec.ts.
import { expect, test } from "@playwright/test";
import { vi, walk, type Path, type Stop } from "./walk";

/** Where this machine is about to write the package, if it does: the warning shows there and only there. */
const CASES: { path: Path; warnsOn: Stop | null }[] = [
  { path: "old", warnsOn: null }, // sends over the network, writes nothing
  { path: "new", warnsOn: "kiem-tra" }, // receives over the network into a package on disk
  { path: "drive-export", warnsOn: null }, // writes an encrypted package to the drive after choosing
  { path: "drive-import", warnsOn: null }, // only reads a package already on the drive
];

for (const { path, warnsOn } of CASES) {
  test(`${path}: whole flow, package warning ${warnsOn ? `on ${warnsOn}` : "hidden"}`, async ({ page }) => {
    const seen: Stop[] = [];
    await walk(page, path, async (stop) => {
      if (stop !== "chon" && stop !== "kiem-tra" && stop !== "xuat-sheet") return;
      seen.push(stop);
      const warning = page.getByRole("note").filter({ hasText: vi.preflight.packageWarning.title });
      await expect(warning, stop).toHaveCount(stop === warnsOn ? 1 : 0);
      if (stop === warnsOn) {
        const link = path.startsWith("drive") ? "drive" : "network";
        await expect(warning).toContainText(vi.preflight.packageWarning[link]);
      }
    });
    if (warnsOn) expect(seen).toContain(warnsOn);
  });
}

test("Kiểm tra trước without a plan shows the agent's error and cannot start", async ({ page }) => {
  await page.goto("/#/kiem-tra");
  await expect(page.getByRole("alert")).toHaveText("Chưa chọn mục nào để chuyển.");
  await expect(page.getByRole("button", { name: vi.preflight.start })).toBeDisabled();
});

test("Hoàn tất without a transfer says so", async ({ page }) => {
  await page.goto("/#/hoan-tat");
  await expect(page.getByRole("alert")).toHaveText(vi.done.noTransfer);
});

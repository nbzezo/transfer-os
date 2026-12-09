// The four ways through the wizard (PR #19, #20, #22, #25 checked by hand), and the unencrypted package warning
// (ADR 0008 §5): shown exactly when this machine writes the package to disk.
import { expect, test } from "@playwright/test";
import { vi, walk, type Path } from "./walk";

const CASES: { path: Path; warns: boolean }[] = [
  { path: "old", warns: false }, // sends over the network, writes nothing
  { path: "new", warns: true }, // receives over the network into a package on disk
  { path: "drive-export", warns: true }, // writes the package to the drive
  { path: "drive-import", warns: false }, // only reads a package already on the drive
];

for (const { path, warns } of CASES) {
  test(`${path}: whole flow, package warning ${warns ? "shown" : "hidden"}`, async ({ page }) => {
    await walk(page, path, async (stop) => {
      if (stop !== "kiem-tra") return;
      const warning = page.getByRole("note").filter({ hasText: vi.preflight.packageWarning.title });
      await expect(warning).toHaveCount(warns ? 1 : 0);
      if (warns) {
        const link = path.startsWith("drive") ? "drive" : "network";
        await expect(warning).toContainText(vi.preflight.packageWarning[link]);
      }
    });
  });
}

test("start without a plan shows the agent's error", async ({ page }) => {
  await page.goto("/#/kiem-tra");
  await page.getByRole("button", { name: vi.preflight.item.low_space.action }).click();
  await page.getByRole("button", { name: vi.preflight.start }).click();
  await expect(page.getByRole("alert")).toHaveText("Chưa chọn mục nào để chuyển.");
});

test("Hoàn tất without a transfer says so", async ({ page }) => {
  await page.goto("/#/hoan-tat");
  await expect(page.getByRole("alert")).toHaveText(vi.done.noTransfer);
});

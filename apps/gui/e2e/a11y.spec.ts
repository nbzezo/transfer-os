// Screen reader and keyboard checks on every screen and sheet, normal and High Contrast (forced colors).
// SCREENSHOTS=1 npm run test:e2e -- a11y   writes the High Contrast shots to docs/screenshots/.
import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";
import { checkTabOrder, pick, STOPS, vi, walk } from "./walk";

// Old and new machine together pass every screen (ADR 0011 mục 3: each role has its own).
for (const colorScheme of ["light", "dark"] as const)
  for (const path of ["old", "new"] as const)
    test(`${colorScheme}, ${path} machine: no serious or critical axe violations, Tab reaches every control with a ring`, async ({
      page,
    }) => {
      await page.emulateMedia({ colorScheme });
      await walk(page, path, async (stop) => {
        // Let entry animations finish first: `.panel` fades in from opacity 0 (panel-in), and axe measuring
        // contrast mid-fade reports random color-contrast failures on slow runners. Infinite ones (spinner) skipped.
        await page.evaluate(() =>
          Promise.all(
            document
              .getAnimations()
              .filter((a) => a.effect?.getComputedTiming().iterations !== Infinity)
              .map((a) => a.finished.catch(() => undefined)),
          ),
        );
        const { violations } = await new AxeBuilder({ page }).analyze();
        const bad = violations
          .filter((v) => v.impact === "serious" || v.impact === "critical")
          .map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(" ")).join(", ")}`);
        expect(bad, `axe on ${stop}`).toEqual([]);
        await checkTabOrder(page);
      });
    });

test("pairing code is read digit by digit", async ({ page }) => {
  await page.goto("/#/chao-mung");
  await pick(page, vi.welcome.new);
  await page.getByRole("button", { name: vi.common.continue }).click();
  await expect(page.locator(".connect__pair .sr-only")).toHaveText(/^\d( \d){5}$/);
  await expect(page.locator(".connect__code")).toHaveAttribute("aria-hidden", "true");
});

for (const path of ["old", "new"] as const)
  test(`High Contrast, ${path} machine: every screen keeps its focus rings`, async ({ page }) => {
    await page.emulateMedia({ forcedColors: "active" });
    await walk(page, path, async (stop) => {
      await checkTabOrder(page);
      if (process.env.SCREENSHOTS) {
        const n = String(STOPS.indexOf(stop) + 1).padStart(2, "0");
        await page.screenshot({ path: `docs/screenshots/hc-${n}-${stop}.png` });
      }
    });
  });

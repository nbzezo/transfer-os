// Chọn: install tree of an app moved whole (ADR 0014 mục 8 bước 3), on the mock backend with the tree sample.
import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
import { appButton, button, mock, oldMachineChoosing, sendEncrypted, vi } from "./walk";

const S = vi.select.sheet;
const T = vi.select.tree;
const fill = (s: string, vars: Record<string, string>) => s.replace(/\{(\w+)\}/g, (_, k) => vars[k]);

async function choosingWithTree(page: Page) {
  await page.addInitScript(() => sessionStorage.setItem("tos.mock.tree", "1"));
  await oldMachineChoosing(page);
}

const misaSheet = async (page: Page) => {
  await appButton(page, "MISA SME 2023").click();
  const sheet = page.getByRole("dialog", { name: "MISA SME 2023" });
  await expect(sheet).toBeVisible();
  return sheet;
};

test("a sensitive item in MISA's install tree holds the export until it is ticked by hand", async ({ page }) => {
  await choosingWithTree(page);
  const send = button(page, vi.select.send);
  const blocked = fill(T.blocked, { apps: "MISA SME 2023" });

  // Held: the app row says why, the button is off and described by the reason.
  await expect(appButton(page, "MISA SME 2023")).toContainText(fill(T.appRow, { n: "1" }));
  await expect(page.locator("#select-tree")).toHaveText(blocked);
  await expect(send).toBeDisabled();
  await expect(send).toHaveAccessibleDescription(blocked);

  // The folder and the exe are ticked and locked; the licence key is not ticked and says it must be.
  const sheet = await misaSheet(page);
  const part = (name: string) => sheet.getByRole("checkbox", { name: new RegExp(`^${name.replace(".", "\\.")} `) });
  const folder = sheet.getByRole("checkbox", { name: /^MISA SME\.NET 2023 / });
  await expect(sheet.locator(".select__part")).toHaveCount(3);
  for (const locked of [folder, part("MISA.SME.exe")]) {
    await expect(locked).toBeChecked();
    await expect(locked).toBeDisabled();
    await expect(locked).toHaveAccessibleDescription(S.treeLocked);
  }
  const licence = part("license.key");
  await expect(licence).not.toBeChecked();
  await expect(licence).toBeEnabled();
  await expect(licence).toHaveAccessibleDescription(`${S.sensitive} ${S.treeSensitive}`);

  const { violations } = await new AxeBuilder({ page }).include("dialog[open]").analyze();
  expect(violations.filter((v) => v.impact === "serious" || v.impact === "critical").map((v) => v.id)).toEqual([]);

  // Ticked by hand: the export goes, with the whole tree.
  const idOf = async (box: typeof licence) => Number((await box.getAttribute("id"))!.replace("chk-", ""));
  const tree = await Promise.all([folder, part("MISA.SME.exe"), licence].map(idOf));
  await licence.check();
  await button(page, vi.common.done).click();
  await expect(page.locator("#select-tree")).toHaveCount(0);
  await expect(appButton(page, "MISA SME 2023")).not.toContainText(fill(T.appRow, { n: "1" }));
  await expect(send).toBeEnabled();
  await send.click(); // set_plan, then start fails: not paired in this test
  await sendEncrypted(page);
  const plan = (await mock(page, "plan()")) as { selected: number[] };
  expect(plan.selected).toEqual(expect.arrayContaining(tree));
});

test("moved another way, MISA no longer holds the export; moved whole again, the sensitive item is unticked", async ({
  page,
}) => {
  await choosingWithTree(page);
  const send = button(page, vi.select.send);
  const sheet = await misaSheet(page);
  const licence = sheet.getByRole("checkbox", { name: /^license\.key / });
  const exe = sheet.getByRole("checkbox", { name: /^MISA\.SME\.exe / });

  await sheet.getByRole("radio", { name: vi.select.strategy.skip }).check();
  await expect(page.locator("#select-tree")).toHaveCount(0);
  await expect(send).toBeEnabled();
  // Free again: no lock, no tree note.
  await expect(exe).toBeEnabled();
  await expect(exe).not.toHaveAccessibleDescription(S.treeLocked);

  await sheet.getByRole("radio", { name: vi.select.strategy.copy_whole }).check();
  await expect(exe).toBeChecked();
  await expect(exe).toBeDisabled();
  await expect(licence).not.toBeChecked();
  await expect(page.locator("#select-tree")).toHaveText(fill(T.blocked, { apps: "MISA SME 2023" }));
  await expect(send).toBeDisabled();
});

test("without the tree sample nothing is held (the other screens' sample)", async ({ page }) => {
  await oldMachineChoosing(page);
  await expect(page.locator("#select-tree")).toHaveCount(0);
  await expect(button(page, vi.select.send)).toBeEnabled();
});

// App sheet on Chọn and app rows on Đang chuyển (P4-10, ADR 0013 mục 1, 3), on the mock backend.
import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";
import { appButton, button, mock, newMachineChoosing, oldMachineChoosing, sendEncrypted, vi } from "./walk";

const S = vi.select.sheet;

test("Git sheet: name, tier word, reasons, notes, unverified winget id, opt-in parts unticked with labels", async ({
  page,
}) => {
  await oldMachineChoosing(page);
  await appButton(page, "Git").click();
  const sheet = page.getByRole("dialog", { name: "Git" });
  await expect(sheet).toBeVisible();

  // Case 1, 2: name, version, publisher; the tier as a word, not color alone.
  await expect(sheet.getByRole("heading", { name: "Git", level: 2 })).toBeVisible();
  await expect(sheet).toContainText("The Git Development Community · 2.47.1");
  await expect(sheet.locator(".sheet__header .tag")).toHaveText(vi.tags.yellow);

  // Case 3: one line per reason and per note.
  const reasons = sheet.getByRole("heading", { name: S.reasons }).locator("+ ul > li");
  await expect(reasons).toHaveText(["Mã winget tìm theo tên, chưa chắc đúng", "Sẽ chép nguyên khối chương trình"]);
  const notes = sheet.getByRole("heading", { name: S.notes }).locator("+ ul > li");
  await expect(notes).toHaveCount(1);

  // Case 10: the id with "chưa xác minh".
  await expect(sheet.locator(".select__winget")).toContainText("Git.Git");
  await expect(sheet.locator(".select__winget")).toContainText(S.unverified);

  // Case 4–7: one checkbox per part; guessed and sensitive unticked, labelled and warned.
  const named = (name: string) => ({ name: new RegExp(`^${name.replace(".", "\\.")} `) });
  const part = (name: string) => sheet.getByRole("checkbox", named(name));
  // `has` is matched inside each row, so it starts from the page, not from the sheet.
  const row = (name: string) =>
    sheet.locator(".select__part").filter({ has: page.getByRole("checkbox", named(name)) });
  await expect(sheet.locator(".select__part")).toHaveCount(4);
  await expect(part(".gitconfig")).toBeChecked();
  await expect(part(".git-credentials")).not.toBeChecked();
  await expect(part("git")).not.toBeChecked();
  await expect(part(".ssh")).not.toBeChecked();
  await expect(row(".gitconfig")).not.toContainText(S.guessed);
  await expect(row(".gitconfig")).not.toContainText(S.sensitive);
  await expect(row(".git-credentials")).toContainText(S.sensitive);
  await expect(row(".git-credentials").locator(".badge")).toHaveCount(0);
  await expect(row("git").locator(".badge")).toContainText(S.guessed);
  await expect(row("git")).not.toContainText(S.sensitive);
  await expect(row(".ssh").locator(".badge")).toContainText(S.guessed);
  await expect(row(".ssh")).toContainText(S.sensitive);
  // The warning is the checkbox's description, for screen readers too.
  await expect(part(".git-credentials")).toHaveAccessibleDescription(S.sensitive);

  // Case 6, 8: ticking keeps the warning; the choice goes into the Plan.
  await part(".git-credentials").check();
  await expect(part(".git-credentials")).toBeChecked();
  await expect(row(".git-credentials")).toContainText(S.sensitive);

  const { violations } = await new AxeBuilder({ page }).include("dialog[open]").analyze();
  expect(violations.filter((v) => v.impact === "serious" || v.impact === "critical").map((v) => v.id)).toEqual([]);

  const idOf = async (name: string) => Number((await part(name).getAttribute("id"))!.replace("chk-", ""));
  const [config, credentials, guessed, ssh] = await Promise.all(
    [".gitconfig", ".git-credentials", "git", ".ssh"].map(idOf),
  );
  await button(page, vi.common.done).click();
  await button(page, vi.select.send).click(); // set_plan, then start fails: not paired in this test
  await sendEncrypted(page);
  const plan = (await mock(page, "plan()")) as { selected: number[] };
  expect(plan.selected).toEqual(expect.arrayContaining([config, credentials]));
  expect(plan.selected).not.toContain(guessed);
  expect(plan.selected).not.toContain(ssh);
});

test("Zalo sheet: empty notes hide their section; a confident winget id is not marked", async ({ page }) => {
  await oldMachineChoosing(page);
  await appButton(page, "Zalo").click();
  const sheet = page.getByRole("dialog", { name: "Zalo" });
  await expect(sheet).toBeVisible();
  await expect(sheet.locator(".sheet__header .tag")).toHaveText(vi.tags.green);
  await expect(sheet.getByRole("heading", { name: S.reasons })).toBeVisible();
  await expect(sheet.getByRole("heading", { name: S.notes })).toHaveCount(0);
  await expect(sheet.locator(".select__winget")).toContainText("VNG.ZaloPC");
  await expect(sheet.locator(".select__winget")).not.toContainText(S.unverified);
});

test("Kaspersky sheet: a red tier reads as a word too", async ({ page }) => {
  await oldMachineChoosing(page);
  await appButton(page, "Kaspersky Standard").click();
  const sheet = page.getByRole("dialog", { name: "Kaspersky Standard" });
  await expect(sheet).toBeVisible();
  await expect(sheet.locator(".sheet__header .tag")).toHaveText(vi.tags.red); // case 2
});

test("Đang chuyển: each app shows its latest state; unknown apps are left out", async ({ page }) => {
  await newMachineChoosing(page);
  await expect(button(page, vi.common.continue)).toBeEnabled({ timeout: 15_000 });
  await button(page, vi.common.continue).click();
  await button(page, vi.preflight.start).click();
  await expect(page).toHaveURL(/#\/dang-chuyen$/);
  await button(page, vi.transfer.pause).click(); // keeps the mock from finishing mid-test

  // The mock sends the first states before `start` answers, so before this screen listens (app-store.ts).

  const apps = page.getByRole("region", { name: vi.transfer.apps });
  const row = (name: string) => apps.locator("li").filter({ hasText: name });
  await expect(row("Zalo")).toContainText(vi.transfer.appState.installing);
  await expect(row("Git")).toContainText(vi.transfer.appState.applying);
  await expect(apps.locator("li")).toHaveCount(3); // Zalo, MISA, Git move; Kaspersky is by hand

  await mock(page, `emit({ event: "app", data: { app: 1, state: { state: "installing", attempt: 2 } } })`);
  await expect(row("Zalo")).toContainText(vi.transfer.appState.retrying.replace("{n}", "2"));
  await mock(page, `emit({ event: "app", data: { app: 1, state: { state: "done", outcome: "failed" } } })`);
  await mock(page, `emit({ event: "app", data: { app: 404, state: { state: "applying" } } })`);
  await expect(row("Zalo")).toContainText(vi.transfer.appState.done.failed);
  await expect(row("Zalo")).not.toContainText(vi.transfer.appState.installing);
  await expect(apps.locator("li")).toHaveCount(3);
});

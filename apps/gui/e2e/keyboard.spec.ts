// Keyboard only: arrows pick radios and tabs, Enter/Space press, Esc closes a sheet and focus goes back.
import { expect, test, type Page } from "@playwright/test";
import { appButton, button, newMachineChoosing, oldMachineChoosing, vi } from "./walk";

const focused = (page: Page) => page.evaluate(() => document.activeElement?.textContent?.trim() ?? "");

test("Chào mừng → Kết nối → Quét with the keyboard", async ({ page }) => {
  await page.goto("/#/chao-mung");
  await expect(button(page, vi.common.continue)).toBeEnabled();
  await page.getByRole("radio", { name: vi.welcome.new }).focus();
  await page.keyboard.press("ArrowLeft");
  await expect(page.getByRole("radio", { name: vi.welcome.old })).toBeChecked();
  await button(page, vi.common.continue).focus();
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/#\/ket-noi$/);

  const peer = page.getByRole("radio", { name: "DESKTOP-MOI" });
  await peer.focus();
  await page.keyboard.press("Space");
  await expect(peer).toBeChecked();
  await button(page, vi.connect.match).focus();
  await page.keyboard.press("Space");
  await expect(page).toHaveURL(/#\/quet$/);
});

test("Esc closes the app sheet on Chọn and focus returns to its button", async ({ page }) => {
  await oldMachineChoosing(page);
  const details = appButton(page, "Zalo");
  await details.focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("dialog")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toBeHidden();
  await expect(details).toBeFocused();
});

test("Hoàn tác: Esc cancels, Enter confirms", async ({ page }) => {
  // Reach Hoàn tất the short way: the package comes, keep everything, start, let the mock finish.
  await newMachineChoosing(page);
  await expect(button(page, vi.common.continue)).toBeEnabled({ timeout: 15_000 });
  await button(page, vi.common.continue).click();
  await button(page, vi.preflight.start).click();
  await expect(page).toHaveURL(/#\/hoan-tat$/, { timeout: 30_000 });

  const undo = button(page, vi.done.undo);
  await undo.focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("dialog")).toBeVisible();
  expect(await focused(page)).toBe(vi.common.cancel); // the safe choice has focus
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toBeHidden();
  await expect(undo).toBeFocused();

  await page.keyboard.press("Enter");
  await page.keyboard.press("Tab");
  expect(await focused(page)).toBe(vi.done.undoConfirm);
  await page.keyboard.press("Enter");
  await expect(page.getByRole("heading", { name: vi.done.undone })).toBeVisible({ timeout: 15_000 });
});

test("Cài đặt: arrows move between tabs", async ({ page }) => {
  await page.goto("/#/cai-dat");
  await page.getByRole("tab", { name: vi.settings.tabSettings }).focus();
  await page.keyboard.press("ArrowRight");
  await expect(page.getByRole("tab", { name: vi.settings.tabLog })).toBeFocused();
  await expect(page.getByRole("tab", { name: vi.settings.tabLog })).toHaveAttribute("aria-selected", "true");
});

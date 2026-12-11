// Package password (ADR 0015 mục 7) and pre-sync / hand-over (ADR 0016 mục 5–8) on the mock agent, one behaviour
// per test (P6-1d, P6-2d). Passwords are made per run; none is fixed in the tests.
import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
import {
  button,
  consoleLines,
  exportEncrypted,
  leftNowhere,
  mock,
  newPassword,
  oldMachineChoosing,
  oldPairedChoosing,
  pick,
  screen,
  vi,
} from "./walk";

const sheet = (page: Page) => page.getByRole("dialog", { name: vi.export.title });
const kind = (page: Page, k: "full" | "presync" | "handover") =>
  sheet(page).getByRole("radio", { name: new RegExp(`^${vi.export.kindDesc[k].replace(/[()]/g, "\\$&")}`) });
const exports = (page: Page) =>
  page.evaluate(() => (globalThis as unknown as { __tosMock: { exports(): unknown[] } }).__tosMock.exports());

/** Fails on serious or critical axe findings on what is shown now. */
async function axe(page: Page, where: string) {
  const { violations } = await new AxeBuilder({ page }).analyze();
  const bad = violations.filter((v) => v.impact === "serious" || v.impact === "critical").map((v) => v.id);
  expect(bad, `axe on ${where}`).toEqual([]);
}

/**
 * New machine, Chào mừng: import from the drive. `setup` runs on the mock first (it lives in page memory, so it is
 * set after loading the page).
 */
async function importFromDrive(page: Page, setup?: string) {
  await page.goto("/#/chao-mung");
  await page.reload(); // a fresh mock, also when the URL was already this one
  await expect(button(page, vi.common.continue)).toBeEnabled();
  if (setup) await mock(page, setup);
  await pick(page, vi.welcome.drive);
  await pick(page, vi.welcome.driveImport);
  await page.getByLabel(vi.welcome.driveDir).fill("E:\\TransferOS\\0123456789abcdef");
  await button(page, vi.common.continue).click();
}

test("1. export is encrypted by default; short or mismatched passwords stop it; unticking warns and sends none", async ({
  page,
}) => {
  await oldMachineChoosing(page, "drive");
  await expect(page.getByRole("note").filter({ hasText: vi.preflight.packageWarning.title })).toHaveCount(0);
  await button(page, vi.select.export).click();
  const s = sheet(page);
  await expect(s).toBeVisible();
  await expect(kind(page, "full")).toBeChecked();
  await expect(s.getByRole("checkbox", { name: vi.export.noEncrypt })).not.toBeChecked();
  await expect(s.getByText(vi.export.noRecovery)).toBeVisible();
  await axe(page, "export sheet");

  const write = s.getByRole("button", { name: vi.select.export, exact: true });
  await s.getByLabel(vi.export.password, { exact: true }).fill("1234567");
  await s.getByLabel(vi.export.passwordAgain).fill("1234567");
  await write.click();
  await expect(s.getByRole("alert")).toHaveText(vi.export.problem.passwordShort);
  const p = newPassword();
  await s.getByLabel(vi.export.password, { exact: true }).fill(p);
  await s.getByLabel(vi.export.passwordAgain).fill(`${p}x`);
  await write.click();
  await expect(s.getByRole("alert")).toHaveText(vi.export.problem.passwordMismatch);
  expect(await exports(page)).toEqual([]);

  await s.getByRole("checkbox", { name: vi.export.noEncrypt }).check();
  await expect(s.getByLabel(vi.export.password, { exact: true })).toHaveCount(0);
  const warning = s.getByRole("note").filter({ hasText: vi.preflight.packageWarning.title });
  await expect(warning).toContainText(vi.preflight.packageWarning.drive);
  await expect(write).toHaveAttribute("aria-describedby", "package-warning-detail");
  await axe(page, "export sheet, unencrypted");
  await write.click();
  await screen(page, vi.send.drive.title);
  expect(await exports(page)).toEqual([{ dir: "E:\\TransferOS", presync: false, base_dir: null, encrypted: false }]);
});

test("2. encrypted package on the drive: asked for, opened with the right password, labelled encrypted", async ({
  page,
}) => {
  const p = newPassword();
  await importFromDrive(page, `nextPackage({ password: ${JSON.stringify(p)} })`);
  const field = page.getByLabel(vi.import.password);
  await expect(field).toBeVisible();
  await expect(field).toHaveAttribute("type", "password");
  await expect(page.getByText(vi.import.passwordPrompt)).toBeVisible();
  await axe(page, "import password");
  await field.fill(p);
  await button(page, vi.import.open).click();
  await expect(page).toHaveURL(/#\/chon$/, { timeout: 15_000 });
  const label = page.locator(".sidebar__package");
  await expect(label).toContainText(vi.package.encrypted);
  await expect(label).not.toContainText(vi.package.plain);
});

test("3. wrong passwords are said plainly; after the agent's third, nothing more is tried", async ({ page }) => {
  const p = newPassword();
  await importFromDrive(page, `nextPackage({ password: ${JSON.stringify(p)} })`);
  const field = page.getByLabel(vi.import.password);
  for (let i = 0; i < 3; i++) {
    await field.fill(`${p}-${i}`);
    await button(page, vi.import.open).click();
    await expect(page.getByRole("alert")).toHaveText("Mật khẩu không đúng, hoặc thông tin khóa trong gói bị hỏng.");
    await expect(field).toHaveValue(""); // not kept for the next try
  }
  await field.fill(p);
  await button(page, vi.import.open).click();
  await expect(page.getByRole("alert")).toHaveText(
    "Đã nhập sai mật khẩu 3 lần cho gói này; đóng rồi mở lại Transfer OS để thử tiếp.",
  );
  await expect(field).toBeDisabled();
  await expect(button(page, vi.import.open)).toBeDisabled();
  await expect(page).toHaveURL(/#\/chao-mung$/);
});

test("4. a package in the clear is labelled KHÔNG mã hóa", async ({ page }) => {
  await importFromDrive(page);
  await expect(page).toHaveURL(/#\/chon$/, { timeout: 15_000 });
  await expect(page.locator(".sidebar__package")).toContainText(vi.package.plain);
  await expect(page.locator(".sidebar__package")).toContainText(vi.package.plainHint);
});

/** New machine: a pre-sync package came over the network; the waiting screen is up. */
async function presyncReceived(page: Page) {
  await page.addInitScript(() => {
    sessionStorage.setItem("tos.role", "target");
    sessionStorage.setItem("tos.link", "network");
  });
  await page.goto("/#/dang-nhan");
  await screen(page, vi.receive.network.title);
  await mock(page, "nextPackage({ presync: true })");
  await mock(page, "deliver()");
  await screen(page, vi.presync.title, 15_000);
  await expect(page.getByText(vi.presync.body.replace("{name}", "LAPTOP-KETOAN"))).toBeVisible();
  await expect(page.locator(".sidebar__route")).toHaveCount(0); // nothing to choose yet
}

test("5. a pre-sync package waits for the hand-over; Áp bản này asks first", async ({ page }) => {
  await presyncReceived(page);
  await axe(page, "pre-sync waiting");

  await button(page, vi.presync.apply).click();
  const confirm = page.getByRole("dialog", { name: vi.presync.applyTitle });
  await expect(confirm).toBeVisible();
  await expect(confirm.getByText(vi.presync.applyBody)).toBeVisible();
  await confirm.getByRole("button", { name: vi.common.cancel }).click();
  await expect(confirm).toBeHidden();
  await screen(page, vi.presync.title);

  await button(page, vi.presync.apply).click();
  await confirm.getByRole("button", { name: vi.presync.apply, exact: true }).click();
  await expect(page.locator(".sidebar__route")).toBeVisible({ timeout: 15_000 });
});

test("5b. after a reload the pre-sync still waits, and Áp bản này still asks", async ({ page }) => {
  await presyncReceived(page);
  await page.reload();
  await screen(page, vi.presync.title, 15_000);
  await expect(page.locator(".sidebar__route")).toHaveCount(0);
  await button(page, vi.presync.apply).click();
  const confirm = page.getByRole("dialog", { name: vi.presync.applyTitle });
  await expect(confirm).toBeVisible();
  await confirm.getByRole("button", { name: vi.presync.apply, exact: true }).click();
  await expect(page.locator(".sidebar__route")).toBeVisible({ timeout: 15_000 });
});

test("5c. a hand-over package says so on Chọn, also after a reload", async ({ page }) => {
  await importFromDrive(page, 'nextPackage({ base: "b1" })');
  await expect(page).toHaveURL(/#\/chon$/, { timeout: 15_000 });
  await expect(page.locator(".sidebar__package")).toContainText(vi.package.handoverNoDate);
  await page.reload();
  await expect(page.locator(".sidebar__route")).toBeVisible({ timeout: 15_000 });
  const label = page.locator(".sidebar__package");
  await expect(label).toContainText(vi.package.handoverNoDate);
  await expect(label).not.toContainText(vi.package.plain); // `package_ready` is gone after a reload (PR, Lệch 3)
});

test("6. hand-over sends base_dir; base errors are our own words, never a folder", async ({ page }) => {
  await oldMachineChoosing(page, "drive");
  await button(page, vi.select.export).click();
  const s = sheet(page);
  await expect(s.getByText(vi.export.handoverPassword)).toHaveCount(0);
  await kind(page, "handover").check();
  await expect(s.getByText(vi.export.handoverLimit)).toBeVisible();
  // Encrypted exactly when its pre-sync is, with the same password (ADR 0016).
  await expect(s.getByText(vi.export.handoverPassword)).toBeVisible();
  await s.getByRole("checkbox", { name: vi.export.noEncrypt }).check();
  await expect(s.getByText(vi.export.handoverPassword)).toHaveCount(0);
  await s.getByRole("checkbox", { name: vi.export.noEncrypt }).uncheck();
  const write = s.getByRole("button", { name: vi.select.export, exact: true });
  await write.click();
  await expect(s.getByRole("alert")).toHaveText(vi.export.problem.baseRequired);

  const base = "E:\\TransferOS\\0123456789abcdef";
  await s.getByLabel(vi.export.baseDir).fill(base);
  await mock(page, 'failNext("export_to", "base_missing", "Gói nền thiếu ở E:\\\\TransferOS\\\\0123456789abcdef")');
  await exportEncrypted(page);
  // The drive's own words for the pre-sync folder (P6-3 (a2)); over the network they stay `package.error.*`.
  await expect(s.getByRole("alert")).toHaveText(vi.export.baseError.base_missing);
  await expect(s.getByRole("alert")).not.toContainText("E:\\");

  await exportEncrypted(page); // the password is asked again: not kept after a call
  await screen(page, vi.send.drive.title);
  expect(await exports(page)).toEqual([{ dir: "E:\\TransferOS", presync: false, base_dir: base, encrypted: true }]);

  const words = { base_mismatch: vi.import.base.mismatch, base_already_applied: vi.package.error.base_already_applied };
  for (const code of ["base_mismatch", "base_already_applied"] as const) {
    await importFromDrive(page, `failNext("import_from", "${code}", "Gói ở E:\\\\TransferOS: lỗi")`);
    await expect(page.getByRole("alert")).toHaveText(words[code]);
  }
});

test("6b. pre-sync on the drive is encrypted by default and sends presync", async ({ page }) => {
  await oldMachineChoosing(page, "drive");
  await button(page, vi.select.export).click();
  await kind(page, "presync").check();
  await expect(sheet(page).getByRole("checkbox", { name: vi.export.noEncrypt })).not.toBeChecked();
  await exportEncrypted(page);
  await screen(page, vi.send.drive.title);
  expect(await exports(page)).toEqual([{ dir: "E:\\TransferOS", presync: true, base_dir: null, encrypted: true }]);
});

test("7. over the network the pre-sync packages the new machine holds are named only once Bàn giao is picked", async ({
  page,
}) => {
  // What the new machine holds may be any encrypted package, not only a pre-sync (#126): nothing is said about it
  // until the user asks to hand over on one.
  await oldPairedChoosing(page, "LAPTOP-KETOAN");
  await expect(page.getByText("LAPTOP-KETOAN", { exact: false })).toHaveCount(0);
  await button(page, vi.select.send).click();
  const s = page.getByRole("dialog", { name: vi.sendSheet.title });
  await expect(s).toBeVisible();
  await expect(s.getByText("LAPTOP-KETOAN", { exact: false })).toHaveCount(0);
  await s.getByRole("radio", { name: new RegExp(`^${vi.export.kindDesc.presync.replace(/[()]/g, "\\$&")}`) }).check();
  await expect(s.getByText("LAPTOP-KETOAN", { exact: false })).toHaveCount(0);
  await s.getByRole("radio", { name: new RegExp(`^${vi.export.kindDesc.handover}`) }).check();
  await expect(s.getByText("LAPTOP-KETOAN", { exact: false })).toHaveCount(1);
});

test("8. the password reaches neither storage, the URL, the page nor the console", async ({ page }) => {
  const lines = consoleLines(page);
  await oldMachineChoosing(page, "drive");
  await button(page, vi.select.export).click();
  const written = await exportEncrypted(page);
  await screen(page, vi.send.drive.title);
  await leftNowhere(page, written, lines);

  const opened = newPassword();
  await importFromDrive(page, `nextPackage({ password: ${JSON.stringify(opened)} })`);
  await page.getByLabel(vi.import.password).fill(`${opened}-wrong`);
  await button(page, vi.import.open).click();
  await expect(page.getByRole("alert")).toBeVisible();
  await leftNowhere(page, `${opened}-wrong`, lines);
  await page.getByLabel(vi.import.password).fill(opened);
  await button(page, vi.import.open).click();
  await expect(page).toHaveURL(/#\/chon$/, { timeout: 15_000 });
  await leftNowhere(page, opened, lines);
});

// Hand-over packages on a drive (P6-3 (a2), ADR 0016 mục 7) on the mock agent: export with its pre-sync, import with
// the pre-sync beside it or picked, the pre-sync's password, a drive changed before start. One behaviour per test.
// Passwords are made per run; none is fixed in the tests.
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
  pick,
  screen,
  vi,
} from "./walk";

const PACKAGE = "E:\\TransferOS\\0123456789abcdef";
const PRESYNC = "fedcba9876543210";
const field = (page: Page, label: string) => page.getByLabel(label, { exact: true });
type ImportSeen = { dir: string; base_dir: string | null; encrypted: boolean };
const imports = (page: Page) =>
  page.evaluate(() => (globalThis as unknown as { __tosMock: { imports(): ImportSeen[] } }).__tosMock.imports());

/** Fails on serious or critical axe findings on what is shown now. */
async function axe(page: Page, where: string) {
  const { violations } = await new AxeBuilder({ page }).analyze();
  const bad = violations.filter((v) => v.impact === "serious" || v.impact === "critical").map((v) => v.id);
  expect(bad, `axe on ${where}`).toEqual([]);
}

/** New machine, Chào mừng: import from the drive. `setup` runs on the mock first (it lives in page memory). */
async function importFromDrive(page: Page, setup: string) {
  await page.goto("/#/chao-mung");
  await page.reload(); // a fresh mock, also when the URL was already this one
  await expect(button(page, vi.common.continue)).toBeEnabled();
  await mock(page, setup);
  await pick(page, vi.welcome.drive);
  await pick(page, vi.welcome.driveImport);
  await page.getByLabel(vi.welcome.driveDir).fill(PACKAGE);
  await button(page, vi.common.continue).click();
}

/** The next package is a hand-over on `PRESYNC`; `password` encrypts it, `basePassword` its pre-sync. */
const handover = (drive: { beside: boolean; basePassword?: string }, password?: string) =>
  `nextPackage(${JSON.stringify({ base: PRESYNC, drive, ...(password !== undefined && { password }) })})`;

/** Opened, on Chọn: go on to Kiểm tra trước. */
async function toPreflight(page: Page) {
  await expect(page).toHaveURL(/#\/chon$/, { timeout: 15_000 });
  await button(page, vi.common.continue).click();
  await expect(page).toHaveURL(/#\/kiem-tra$/);
  await expect(page.locator(".preflight__item").first()).toBeVisible();
}

test("1. hand-over export: the hint says same password, same folder; the pre-sync's errors are our own words", async ({
  page,
}) => {
  await oldMachineChoosing(page, "drive");
  await button(page, vi.select.export).click();
  const s = page.getByRole("dialog", { name: vi.export.title });
  await s.getByRole("radio", { name: new RegExp(`^${vi.export.kindDesc.handover}`) }).check();
  await expect(s.getByText(vi.export.baseDirHint)).toBeVisible();
  await s.getByLabel(vi.export.baseDir).fill(`E:\\TransferOS\\${PRESYNC}`);
  for (const code of ["wrong_password", "password_required", "base_missing", "base_mismatch"] as const) {
    await mock(page, `failNext("export_to", "${code}", "Gói nền ở E:\\\\TransferOS\\\\${PRESYNC}: lỗi")`);
    const typed = newPassword();
    await exportEncrypted(page, typed);
    await expect(s.getByRole("alert")).toHaveText(vi.export.baseError[code]);
    await expect(s.getByRole("alert")).not.toContainText("E:\\");
    await expect(s.getByRole("alert")).not.toContainText(typed);
  }
  await exportEncrypted(page);
  await screen(page, vi.send.drive.title);
});

test("2. hand-over with its pre-sync beside it opens at once, without a base_dir", async ({ page }) => {
  await importFromDrive(page, handover({ beside: true }));
  await expect(page).toHaveURL(/#\/chon$/, { timeout: 15_000 });
  await expect(page.getByText(vi.package.handoverNoDate)).toBeVisible();
  expect(await imports(page)).toEqual([{ dir: PACKAGE, base_dir: null, encrypted: false }]);
});

test("3. no pre-sync beside it: pick the folder and type the password again; the retry carries no old password", async ({
  page,
}) => {
  const p = newPassword();
  await importFromDrive(page, handover({ beside: false }, p));
  await field(page, vi.import.password).fill(p);
  await button(page, vi.import.open).click();
  await expect(page.getByRole("alert")).toHaveText(vi.import.base.missing);
  await expect(page.getByText(vi.import.base.missingTitle)).toBeVisible();
  await axe(page, "Chào mừng, pick the pre-sync");

  // The password field is empty again and says why; nothing goes until both are given.
  await expect(field(page, vi.import.password)).toHaveValue("");
  await expect(page.getByText(vi.import.base.passwordAgain)).toBeVisible();
  await expect(button(page, vi.import.open)).toBeDisabled();
  await field(page, vi.import.password).fill(p);
  await field(page, vi.import.password).press("Enter"); // no folder yet: Enter sends nothing either
  await expect(field(page, vi.import.password)).toHaveValue(p);
  await field(page, vi.import.password).fill("");
  await field(page, vi.import.base.dir).fill(`F:\\Cu\\${PRESYNC}`);
  await expect(button(page, vi.import.open)).toBeDisabled();
  expect(await imports(page)).toHaveLength(2); // asked for the password, then no pre-sync
  await field(page, vi.import.password).fill(p);
  await button(page, vi.import.open).click();
  await expect(page).toHaveURL(/#\/chon$/, { timeout: 15_000 });
  expect(await imports(page)).toEqual([
    { dir: PACKAGE, base_dir: null, encrypted: false },
    { dir: PACKAGE, base_dir: null, encrypted: true },
    { dir: PACKAGE, base_dir: `F:\\Cu\\${PRESYNC}`, encrypted: true },
  ]);
});

test("4. pre-sync written with another password: base_mismatch words, locked after 3, another folder unlocks", async ({
  page,
}) => {
  const p = newPassword();
  await importFromDrive(page, handover({ beside: true, basePassword: newPassword() }, p));
  for (let i = 0; i < 3; i++) {
    await field(page, vi.import.password).fill(p);
    await button(page, vi.import.open).click();
    await expect(page.getByRole("alert")).toHaveText(vi.import.base.mismatch);
  }
  await expect(page.getByText(vi.import.base.mismatchTitle)).toBeVisible();
  await field(page, vi.import.password).fill(p);
  await button(page, vi.import.open).click();
  await expect(page.getByRole("alert")).toContainText("3 lần"); // the agent's own words, with their fix
  await expect(button(page, vi.import.open)).toBeDisabled();
  await page.getByLabel(vi.welcome.driveDir).fill("E:\\TransferOS\\1111111111111111");
  await expect(page.getByText(vi.import.base.mismatchTitle)).toHaveCount(0);
  await expect(button(page, vi.common.continue)).toBeEnabled();
});

test("5. a drive changed before start: our words and Mở lại gói, which starts over with the password typed again", async ({
  page,
}) => {
  const p = newPassword();
  await importFromDrive(page, handover({ beside: true }, p));
  await field(page, vi.import.password).fill(p);
  await button(page, vi.import.open).click();
  await toPreflight(page);
  await mock(page, 'failNext("start", "base_mismatch", "Gói nền ở E:\\\\TransferOS đã đổi")');
  await button(page, vi.preflight.start).click();
  await expect(page.getByRole("alert")).toHaveText(vi.preflight.startError.changed);
  await page.getByRole("button", { name: vi.preflight.startError.reopen }).click();

  await expect(page).toHaveURL(/#\/chao-mung$/);
  await expect(page.getByRole("radio", { name: new RegExp(`^${vi.welcome.driveImport}`) })).toBeChecked();
  await expect(page.getByLabel(vi.welcome.driveDir)).toHaveValue("");
  await expect(field(page, vi.import.password)).toHaveCount(0);
  await mock(page, handover({ beside: true }, p));
  await mock(page, "hold()"); // the new package comes only when the test says: the old one must not stand in
  await page.getByLabel(vi.welcome.driveDir).fill(PACKAGE);
  await button(page, vi.common.continue).click();
  await expect(field(page, vi.import.password)).toHaveValue("");
  await field(page, vi.import.password).fill(p);
  await button(page, vi.import.open).click();
  await screen(page, vi.receive.drive.title);
  await expect(page).toHaveURL(/#\/dang-nhan$/);
  await mock(page, "deliver()");
  await expect(page).toHaveURL(/#\/chon$/, { timeout: 15_000 });
});

test("6. base_already_applied at start says which way round; state.json busy is tried again by hand", async ({
  page,
}) => {
  await importFromDrive(page, handover({ beside: true }));
  await toPreflight(page);
  await mock(page, 'failNext("start", "base_already_applied")');
  await button(page, vi.preflight.start).click();
  await expect(page.getByRole("alert")).toHaveText(vi.preflight.startError.baseApplied);
  await expect(page.getByRole("button", { name: vi.preflight.startError.reopen })).toHaveCount(0);

  await importFromDrive(page, "nextPackage({})");
  await toPreflight(page);
  await mock(page, 'failNext("start", "base_already_applied")');
  await button(page, vi.preflight.start).click();
  await expect(page.getByRole("alert")).toHaveText(vi.preflight.startError.consumedAsBase);

  const busy = "Trạng thái gói đang được chương trình khác ghi; thử lại sau giây lát.";
  await mock(page, `failNext("start", "failed", ${JSON.stringify(busy)})`);
  await button(page, vi.preflight.start).click();
  await expect(page.getByRole("alert")).toHaveText(busy);
  await expect(page).toHaveURL(/#\/kiem-tra$/); // nothing tried again by itself
  await button(page, vi.preflight.start).click();
  await expect(page).toHaveURL(/#\/dang-chuyen$/);
});

test("7. the password of a retried hand-over reaches neither storage, the URL, the page nor the console", async ({
  page,
}) => {
  const lines = consoleLines(page);
  const p = newPassword();
  await importFromDrive(page, handover({ beside: false }, p));
  await field(page, vi.import.password).fill(p);
  await button(page, vi.import.open).click();
  await expect(page.getByRole("alert")).toHaveText(vi.import.base.missing);
  await leftNowhere(page, p, lines);
  await field(page, vi.import.base.dir).fill(`F:\\Cu\\${PRESYNC}`);
  await field(page, vi.import.password).fill(p);
  await button(page, vi.import.open).click();
  await expect(page).toHaveURL(/#\/chon$/, { timeout: 15_000 });
  await leftNowhere(page, p, lines);
});

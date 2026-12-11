// Encrypted packages over the network (ADR 0015 mục 7, ADR 0016 mục 5–7; P6-1b GUI) on the mock agent, which
// answers like tos-agent: the old machine's send sheet and `start`, the new machine's locked package, `unlock`,
// `list_received` after a reload, and the old machine dropping the connection on purpose to run Argon2. Passwords
// are made per run; none is fixed in the tests.
import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
import {
  button,
  consoleLines,
  HELD,
  leftNowhere,
  mock,
  newPassword,
  oldPairedChoosing,
  screen,
  sendEncrypted,
  vi,
} from "./walk";

const AGENT = {
  wrongPassword: "Mật khẩu không đúng, hoặc thông tin khóa trong gói bị hỏng.",
  tooManyWrong: "Đã nhập sai mật khẩu 3 lần cho gói này; đóng rồi mở lại Transfer OS để thử tiếp.",
  interrupted: "Kết nối với máy cũ bị gián đoạn (máy cũ đóng kết nối); đang chờ nối lại.",
};

const sheet = (page: Page) => page.getByRole("dialog", { name: vi.sendSheet.title });
const kind = (page: Page, k: "full" | "presync" | "handover") =>
  sheet(page).getByRole("radio", { name: new RegExp(`^${vi.export.kindDesc[k].replace(/[()]/g, "\\$&")}`) });
const starts = (page: Page) =>
  page.evaluate(() => (globalThis as unknown as { __tosMock: { starts(): unknown[] } }).__tosMock.starts());
const day = (unix: number) =>
  new Intl.DateTimeFormat("vi-VN", { day: "2-digit", month: "2-digit", year: "numeric" }).format(unix * 1000);

/** Fails on serious or critical axe findings on what is shown now. */
async function axe(page: Page, where: string) {
  const { violations } = await new AxeBuilder({ page }).analyze();
  const bad = violations.filter((v) => v.impact === "serious" || v.impact === "critical").map((v) => v.id);
  expect(bad, `axe on ${where}`).toEqual([]);
}

test.describe("old machine sends over the network", () => {
  test("encrypted by default: two password fields, then start carries a password; none left anywhere", async ({
    page,
  }) => {
    const lines = consoleLines(page);
    await oldPairedChoosing(page, "");
    await button(page, vi.select.send).click();
    const s = sheet(page);
    await expect(s).toBeVisible();
    await expect(kind(page, "full")).toBeChecked();
    await expect(s.getByRole("checkbox", { name: vi.export.noEncrypt })).not.toBeChecked();
    await expect(s.getByText(vi.export.noRecovery)).toBeVisible();
    for (const label of [vi.export.password, vi.export.passwordAgain]) {
      const field = s.getByLabel(label, { exact: true });
      await expect(field).toHaveAttribute("type", "password");
      await expect(field).toHaveAttribute("autocomplete", "new-password");
    }
    await expect(s.getByText(/nhớ mật khẩu/i)).toHaveCount(0);
    await axe(page, "send sheet");

    const send = s.getByRole("button", { name: vi.select.send, exact: true });
    await s.getByLabel(vi.export.password, { exact: true }).fill("1234567");
    await s.getByLabel(vi.export.passwordAgain).fill("1234567");
    await send.click();
    await expect(s.getByRole("alert")).toHaveText(vi.export.problem.passwordShort);
    const p = newPassword();
    await s.getByLabel(vi.export.password, { exact: true }).fill(p);
    await s.getByLabel(vi.export.passwordAgain).fill(`${p}x`);
    await send.click();
    await expect(s.getByRole("alert")).toHaveText(vi.export.problem.passwordMismatch);
    expect(await starts(page)).toEqual([]);

    const sent = await sendEncrypted(page);
    await screen(page, vi.send.network.title);
    expect(await starts(page)).toEqual([{ nullParams: false, presync: false, base: null, encrypted: true }]);
    await leftNowhere(page, sent, lines);
  });

  test("unticking encryption warns and sends params: null", async ({ page }) => {
    await oldPairedChoosing(page, "");
    await button(page, vi.select.send).click();
    const s = sheet(page);
    await s.getByRole("checkbox", { name: vi.export.noEncrypt }).check();
    await expect(s.getByLabel(vi.export.password, { exact: true })).toHaveCount(0);
    const warning = s.getByRole("note").filter({ hasText: vi.preflight.packageWarning.title });
    await expect(warning).toContainText(vi.preflight.packageWarning.send);
    const send = s.getByRole("button", { name: vi.select.send, exact: true });
    await expect(send).toHaveAttribute("aria-describedby", "package-warning-detail");
    await axe(page, "send sheet, unencrypted");
    await send.click();
    await screen(page, vi.send.network.title);
    expect(await starts(page)).toEqual([{ nullParams: true, presync: false, base: null, encrypted: false }]);
  });

  test("pre-sync cannot be sent in the clear: the tick is gone, with the reason", async ({ page }) => {
    await oldPairedChoosing(page, "");
    await button(page, vi.select.send).click();
    const s = sheet(page);
    await s.getByRole("checkbox", { name: vi.export.noEncrypt }).check(); // ticked on a full package first
    await kind(page, "presync").check();
    await expect(s.getByRole("checkbox", { name: vi.export.noEncrypt })).toHaveCount(0);
    await expect(s.getByText(vi.sendSheet.mustEncrypt)).toBeVisible();
    await expect(s.getByRole("note").filter({ hasText: vi.preflight.packageWarning.title })).toHaveCount(0);
    await expect(s.getByLabel(vi.export.password, { exact: true })).toBeVisible();
    await sendEncrypted(page);
    await screen(page, vi.send.network.title);
    expect(await starts(page)).toEqual([{ nullParams: false, presync: true, base: null, encrypted: true }]);
  });

  test("hand-over: picks a pre-sync the new machine holds, by day (no name when the agent has none)", async ({
    page,
  }) => {
    await oldPairedChoosing(page, "");
    await button(page, vi.select.send).click();
    const s = sheet(page);
    await kind(page, "handover").check();
    await expect(s.getByRole("checkbox", { name: vi.export.noEncrypt })).toHaveCount(0);
    await expect(s.getByText(vi.sendSheet.mustEncrypt)).toBeVisible();
    await expect(s.getByText(vi.export.handoverPassword)).toBeVisible();
    await axe(page, "send sheet, hand-over");
    await sendEncrypted(page);
    await expect(s.getByRole("alert")).toHaveText(vi.sendSheet.problem.baseRequired);

    const base = s.getByRole("radio", { name: vi.sendSheet.baseDate.replace("{date}", day(HELD)), exact: true });
    await base.check();
    await sendEncrypted(page);
    await screen(page, vi.send.network.title);
    expect(await starts(page)).toEqual([{ nullParams: false, presync: false, base: "b1", encrypted: true }]);
  });

  test("hand-over names the old machine when the new one read it; none held says so", async ({ page }) => {
    await oldPairedChoosing(page, "LAPTOP-KETOAN");
    await button(page, vi.select.send).click();
    await kind(page, "handover").check();
    const name = vi.sendSheet.baseFrom.replace("{name}", "LAPTOP-KETOAN").replace("{date}", day(HELD));
    await expect(sheet(page).getByRole("radio", { name, exact: true })).toBeVisible();

    await mock(page, "setBaseCandidates([])");
    await sheet(page).getByRole("button", { name: vi.common.cancel }).click();
    await button(page, vi.select.send).click(); // the list is read again when the sheet opens
    await kind(page, "handover").check();
    await expect(sheet(page).getByText(vi.sendSheet.noBase)).toBeVisible();
    await expect(sheet(page).getByRole("radio", { name })).toHaveCount(0);
  });

  test("a refused start shows the agent's words; the password is gone after the failed call", async ({ page }) => {
    const lines = consoleLines(page);
    await oldPairedChoosing(page, "");
    await button(page, vi.select.send).click();
    const refusal = "Chưa ghép đôi với máy mới; ghép đôi trước, hoặc xuất gói ra ổ rời.";
    await mock(page, `failNext("start", "invalid_state", ${JSON.stringify(refusal)})`);
    const p = await sendEncrypted(page);
    await expect(sheet(page).getByRole("alert")).toHaveText(refusal);
    await expect(sheet(page).getByLabel(vi.export.password, { exact: true })).toHaveValue("");
    await expect(sheet(page).getByLabel(vi.export.passwordAgain)).toHaveValue("");
    await leftNowhere(page, p, lines);
  });

  test("the new machine refusing stops sending with the agent's words, nothing added", async ({ page }) => {
    await oldPairedChoosing(page, "");
    await button(page, vi.select.send).click();
    await sendEncrypted(page);
    await screen(page, vi.send.network.title);
    const why = "Máy mới dừng nhận gói: máy mới không đủ chỗ trống.";
    await mock(page, `sendFailed(${JSON.stringify(why)})`);
    await screen(page, vi.send.network.failed);
    await expect(page.getByRole("alert")).toHaveText(why);
    await button(page, vi.send.network.repair).click();
    await expect(page).toHaveURL(/#\/ket-noi$/);
  });
});

/** New machine, network, on Đang nhận. `setup` runs on the mock once the page is up. */
async function receiving(page: Page) {
  await page.addInitScript(() => {
    sessionStorage.setItem("tos.role", "target");
    sessionStorage.setItem("tos.link", "network");
  });
  await page.goto("/#/dang-nhan");
  await screen(page, vi.receive.network.title);
}

/** An encrypted package `kind` came over the network: the locked screen is up. */
async function lockedArrived(page: Page, password: string, kind = "") {
  await receiving(page);
  await mock(page, `nextPackage({ password: ${JSON.stringify(password)}${kind} })`);
  await mock(page, "deliver()");
  await screen(page, vi.locked.title, 15_000);
}

const row = (page: Page) => page.locator(".locked__row").first();

test.describe("new machine receives an encrypted package over the network", () => {
  test("locked first, opened only on request with the right password; nothing kept", async ({ page }) => {
    const lines = consoleLines(page);
    const p = newPassword();
    await lockedArrived(page, p);
    await expect(page.getByText(vi.locked.body)).toBeVisible();
    await expect(page.locator('input[type="password"]')).toHaveCount(0); // not asked at once
    await expect(page.getByText("LAPTOP-KETOAN")).toHaveCount(0); // unknown before unlock
    await expect(row(page)).toContainText(vi.locked.received.replace("{date}", ""));
    await axe(page, "locked package");

    await row(page).getByRole("button", { name: vi.locked.open }).click();
    const field = page.getByLabel(vi.locked.password);
    await expect(field).toHaveAttribute("type", "password");
    await expect(field).toHaveAttribute("autocomplete", "current-password");
    await axe(page, "unlock");
    await field.fill(p);
    await button(page, vi.locked.unlock).click();
    await expect(page).toHaveURL(/#\/chon$/, { timeout: 15_000 });
    await expect(page.locator(".sidebar__package")).toContainText(vi.package.encrypted);
    await leftNowhere(page, p, lines);
  });

  test("wrong passwords are the agent's sentence; its third-wrong refusal is its sentence too, never our lock", async ({
    page,
  }) => {
    const lines = consoleLines(page);
    const p = newPassword();
    await lockedArrived(page, p);
    await row(page).getByRole("button", { name: vi.locked.open }).click();
    const field = page.getByLabel(vi.locked.password);
    for (let i = 0; i < 3; i++) {
      await field.fill(`${p}-${i}`);
      await button(page, vi.locked.unlock).click();
      await expect(page.getByRole("alert")).toHaveText(AGENT.wrongPassword);
      await expect(field).toHaveValue(""); // not kept for the next try
      await expect(field).toBeEnabled();
    }
    await field.fill(p);
    await button(page, vi.locked.unlock).click();
    await expect(page.getByRole("alert")).toHaveText(AGENT.tooManyWrong);
    await expect(field).toHaveValue("");
    // The counter is the agent's: the GUI keeps the next try open, and the agent refuses it again with its sentence.
    await expect(field).toBeEnabled();
    await field.fill(p);
    await expect(button(page, vi.locked.unlock)).toBeEnabled();
    await button(page, vi.locked.unlock).click();
    await expect(page.getByRole("alert")).toHaveText(AGENT.tooManyWrong);
    await expect(field).toHaveValue("");
    await expect(field).toBeEnabled();
    await expect(page).toHaveURL(/#\/dang-nhan$/);
    await leftNowhere(page, p, lines);
    await leftNowhere(page, `${p}-0`, lines);
  });

  test("the agent busy (invalid_state) is its sentence; Mở gói stays on and the next try opens", async ({ page }) => {
    const p = newPassword();
    await lockedArrived(page, p);
    const busy = "Đang có việc khác chạy.";
    await mock(page, `failNext("unlock", "invalid_state", ${JSON.stringify(busy)})`);
    await row(page).getByRole("button", { name: vi.locked.open }).click();
    const field = page.getByLabel(vi.locked.password);
    await field.fill(p);
    await button(page, vi.locked.unlock).click();
    await expect(page.getByRole("alert")).toHaveText(busy);
    await expect(field).toHaveValue("");
    await expect(field).toBeEnabled();
    await field.fill(p);
    await expect(button(page, vi.locked.unlock)).toBeEnabled();
    await button(page, vi.locked.unlock).click();
    await expect(page).toHaveURL(/#\/chon$/, { timeout: 15_000 });
  });

  test("a locked pre-sync opens to the pre-sync waiting screen", async ({ page }) => {
    const p = newPassword();
    await lockedArrived(page, p, ", presync: true");
    await row(page).getByRole("button", { name: vi.locked.open }).click();
    await page.getByLabel(vi.locked.password).fill(p);
    await button(page, vi.locked.unlock).click();
    await screen(page, vi.presync.title, 15_000);
  });

  test("base errors on unlock are our own words, never a folder", async ({ page }) => {
    const p = newPassword();
    await lockedArrived(page, p, ', base: "b1"');
    await expect(row(page)).toContainText(vi.locked.handover);
    await mock(page, 'failNext("unlock", "base_already_applied", "Gói x: gói nền b1 đã được áp trên máy này")');
    await row(page).getByRole("button", { name: vi.locked.open }).click();
    await page.getByLabel(vi.locked.password).fill(p);
    await button(page, vi.locked.unlock).click();
    await expect(page.getByRole("alert")).toHaveText(vi.package.error.base_already_applied);
  });

  test("after a reload the received package is listed by its day and opens; no path shown", async ({ page }) => {
    const lines = consoleLines(page);
    const p = newPassword();
    await lockedArrived(page, p);
    const id = await row(page).getAttribute("data-package");
    await page.reload();
    await screen(page, vi.receive.network.title, 15_000);
    await mock(page, `relock(${JSON.stringify(id)}, ${JSON.stringify(p)})`); // the fresh mock's package on disk
    const listed = page.locator(".locked__row");
    await expect(listed).toHaveCount(1);
    await expect(listed).toContainText(vi.locked.received.replace("{date}", ""));
    await expect(page.locator(".locked__list")).not.toContainText("\\");
    await expect(page.locator(".locked__list")).not.toContainText("LAPTOP-KETOAN");
    await axe(page, "received list");

    await listed.getByRole("button", { name: vi.locked.open }).click();
    await page.getByLabel(vi.locked.password).fill(p);
    await button(page, vi.locked.unlock).click();
    await expect(page).toHaveURL(/#\/chon$/, { timeout: 15_000 });
    await leftNowhere(page, p, lines);

    // Opened in this session: not offered again, also after another reload (the agent keeps it open).
    await page.goto("/#/dang-nhan");
    await page.reload();
    await expect(page.locator(".locked__row")).toHaveCount(0);
  });

  test("reopening the app as the new machine: Kết nối offers the packages kept here", async ({ page }) => {
    const p = newPassword();
    await lockedArrived(page, p);
    await page.goto("/#/ket-noi");
    await page.reload();
    await button(page, vi.locked.connectOpen).click();
    await expect(page).toHaveURL(/#\/dang-nhan$/);
    await expect(page.locator(".locked__row")).toHaveCount(1);
  });
});

test.describe("the old machine drops the connection to run Argon2 (fake clock)", () => {
  const warnings = (page: Page) => page.locator(".transfer__warnings");
  const PROGRESS =
    '{ phase: "transferring", done_bytes: 1, total_bytes: 10, done_items: 0, total_items: 0, current: null, bytes_per_sec: 0 }';

  test.beforeEach(async ({ page }) => {
    await page.clock.install({ time: new Date("2026-12-11T08:00:00") });
    await receiving(page);
    await page.clock.pauseAt(new Date("2026-12-11T08:01:00"));
  });

  test("back within 15 seconds: still Đang nhận, the interruption is never shown", async ({ page }) => {
    await mock(page, "interrupt()");
    await page.clock.runFor(10_000);
    await expect(warnings(page)).toHaveCount(0);
    await screen(page, vi.receive.network.title);
    await mock(
      page,
      'emit({ event: "progress", data: { phase: "transferring", done_bytes: 1, total_bytes: 10, done_items: 0, total_items: 0, current: null, bytes_per_sec: 0 } })',
    );
    await page.clock.runFor(10_000);
    await expect(warnings(page)).toHaveCount(0);
    await screen(page, vi.receive.network.title);
    await expect(page.getByText(vi.transfer.phase.transferring)).toBeVisible();
  });

  test("a second interruption starts the 15 seconds again; progress after it drops both", async ({ page }) => {
    await mock(page, "interrupt()");
    await page.clock.runFor(10_000);
    await mock(page, "interrupt()"); // hand-over: Argon2 for the base package after fetch, no progress in between
    await page.clock.runFor(10_000);
    await expect(warnings(page)).toHaveCount(0);
    await screen(page, vi.receive.network.title);
    await mock(page, `emit({ event: "progress", data: ${PROGRESS} })`);
    await page.clock.runFor(20_000);
    await expect(warnings(page)).toHaveCount(0);
    await expect(page.getByText(vi.transfer.phase.transferring)).toBeVisible();
  });

  test("not back 15 seconds after the latest interruption: the held sentences are shown together", async ({ page }) => {
    await mock(page, "interrupt()");
    await page.clock.runFor(10_000);
    await mock(page, 'interrupt("máy cũ tính khóa gói nền")');
    await page.clock.runFor(14_900);
    await expect(warnings(page)).toHaveCount(0);
    await page.clock.runFor(1_100);
    await expect(warnings(page).getByRole("listitem")).toHaveText([
      AGENT.interrupted,
      "Kết nối với máy cũ bị gián đoạn (máy cũ tính khóa gói nền); đang chờ nối lại.",
    ]);
  });

  test("not back after 15 seconds: the agent's sentence is shown", async ({ page }) => {
    await mock(page, "interrupt()");
    await page.clock.runFor(14_900);
    await expect(warnings(page)).toHaveCount(0);
    await screen(page, vi.receive.network.title);
    await page.clock.runFor(200);
    await expect(warnings(page)).toContainText(AGENT.interrupted);
  });
});

// Agent calls of ADR 0009 on the mock: cancel pairing, `unpaired`, preflight checks, free space; plus `warning`.
// The real agent (UAC launch, pipe, user tasks) needs an elevated Windows session: gom vào lượt VM (README).
import { expect, test, type Page } from "@playwright/test";
import { button, mock, pick, vi } from "./walk";

const GIB = 1024 ** 3;

async function toPairingCode(page: Page) {
  await page.goto("/#/chao-mung");
  await pick(page, vi.welcome.new);
  await button(page, vi.common.continue).click();
  await expect(page.getByRole("heading", { name: vi.connect.pairTitle })).toBeVisible();
}

/** Chọn with the default plan sent, landing on Kiểm tra trước. */
async function toPreflight(page: Page) {
  await page.goto("/#/chon");
  await expect(button(page, vi.common.continue)).toBeEnabled({ timeout: 15_000 });
  await button(page, vi.common.continue).click();
  await expect(page).toHaveURL(/#\/kiem-tra$/);
}

test("Hủy ghép đôi cancels and pairing starts again", async ({ page }) => {
  await toPairingCode(page);
  await button(page, vi.connect.cancelPair).click();
  await expect(page.locator(".connect__notice")).toHaveText(vi.connect.cancelled);
  await expect(page.getByRole("heading", { name: vi.connect.pairTitle })).toBeVisible(); // a new code came
  await button(page, vi.common.back).click();
  await expect(page).toHaveURL(/#\/chao-mung$/);
});

for (const reason of ["peer_cancelled", "connection_lost"] as const) {
  test(`unpaired (${reason}) tells why and waits again`, async ({ page }) => {
    await toPairingCode(page);
    await mock(page, `emit({ event: "unpaired", data: { reason: "${reason}" } })`);
    await expect(page.locator(".connect__notice")).toHaveText(vi.connect.unpaired[reason]);
    await expect(button(page, vi.connect.match)).toBeVisible(); // paired again with a new code
  });
}

test("Kiểm tra trước shows the agent's checks with their level; low space blocks until fixed", async ({ page }) => {
  await toPreflight(page);
  const ok = page.locator('.preflight__item[data-code="low_space"]');
  await expect(ok).toHaveAttribute("data-severity", "ok");
  await expect(ok).toContainText(`${vi.preflight.severity.ok}: Đủ chỗ trống`);
  await expect(page.locator('.preflight__item[data-code="wholesale"]')).toHaveAttribute("data-severity", "warning");
  await expect(button(page, vi.preflight.start)).toBeEnabled();

  await mock(page, `setFree(${GIB})`);
  await button(page, vi.preflight.recheck).click();
  const low = page.locator('.preflight__item[data-code="low_space"]');
  await expect(low).toHaveAttribute("data-severity", "error");
  await expect(page.locator(".preflight__item").first()).toHaveAttribute("data-code", "low_space"); // errors first
  await expect(page.getByText(vi.preflight.blocked)).toBeVisible();
  await expect(button(page, vi.preflight.start)).toBeDisabled();

  await mock(page, `setFree(${64 * GIB})`);
  await button(page, vi.preflight.recheck).click();
  await expect(button(page, vi.preflight.start)).toBeEnabled();
});

test("Chọn shows the new machine's free space and flags a drive that is too small", async ({ page }) => {
  await page.goto("/#/chon");
  const free = page.getByText(vi.select.free.replace("{drive}", "C").replace("{free}", "64 GB"));
  await expect(free).toBeVisible({ timeout: 15_000 });
  await expect(free).toHaveClass(/faint/);
  await mock(page, `setFree(${GIB})`);
  await button(page, vi.select.refreshFree).click();
  const small = page.getByText(vi.select.free.replace("{drive}", "C").replace("{free}", "1 GB"));
  await expect(small).toHaveClass(/select__error/);
});

test("a warning during the transfer shows in the list", async ({ page }) => {
  await toPreflight(page);
  await button(page, vi.preflight.start).click();
  await expect(page).toHaveURL(/#\/dang-chuyen$/);
  await mock(page, `emit({ event: "warning", data: { message: "Bỏ qua 1 tệp đang bị khóa" } })`);
  await expect(page.getByRole("heading", { name: vi.transfer.warnings.replace("{n}", "1") })).toBeVisible();
  await expect(page.getByText("Bỏ qua 1 tệp đang bị khóa")).toBeVisible();
});

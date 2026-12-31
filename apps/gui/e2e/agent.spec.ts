// Agent calls of ADR 0009 and 0011 on the mock: cancel pairing, `unpaired`, preflight checks, free space, `warning`,
// and the package going from the old machine to the new one (`package_ready`, `get_manifest`, `package_sent`).
// The real agent (UAC launch, pipe, user tasks) needs an elevated Windows session: gom vào lượt VM (README).
import { expect, test, type Page } from "@playwright/test";
import {
  appButton,
  button,
  exportEncrypted,
  mock,
  newMachineChoosing,
  oldMachineChoosing,
  pick,
  screen,
  sendEncrypted,
  vi,
} from "./walk";

const GIB = 1024 ** 3;

async function toPairingCode(page: Page) {
  await page.goto("/#/chao-mung");
  await pick(page, vi.welcome.new);
  await button(page, vi.common.continue).click();
  await expect(page.getByRole("heading", { name: vi.connect.pairTitle })).toBeVisible();
}

/** New machine: the package came, the default plan is sent, landing on Kiểm tra trước. */
async function toPreflight(page: Page) {
  await newMachineChoosing(page);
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
  await newMachineChoosing(page);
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

test("a warning sent before `start` answers shows too; one from before the start does not", async ({ page }) => {
  await toPreflight(page);
  await mock(page, `emit({ event: "warning", data: { message: "Cảnh báo của lần trước" } })`);
  // The agent's order for "Tài khoản … đang đăng nhập" (`Agent::start`): the warning first, then the reply.
  await page.evaluate(`{
    const m = globalThis.__tosMock;
    const { call } = m;
    m.call = async (c) => {
      const reply = await call(c);
      if (c.method === "start") m.emit({ event: "warning", data: { message: "Tài khoản lan đang đăng nhập" } });
      return reply;
    };
  }`);
  await button(page, vi.preflight.start).click();
  await screen(page, vi.transfer.title);
  await expect(page.locator(".transfer__warnings").getByRole("listitem")).toHaveText(["Tài khoản lan đang đăng nhập"]);
});

type Plan = { selected: number[]; user_map: { source: string; target_account: string }[]; on_conflict: string };
type Apps = { apps: { app: number; strategy: string }[] };

test("new machine: receives in source bytes, then package_ready opens Chọn from get_manifest", async ({ page }) => {
  await page.addInitScript(() => {
    sessionStorage.setItem("tos.role", "target");
    sessionStorage.setItem("tos.link", "network");
  });
  await page.goto("/#/dang-nhan");
  await screen(page, vi.receive.network.title);
  await expect(page.getByText(vi.receive.network.waiting)).toBeVisible();
  await expect(page.locator(".transfer__percent")).toHaveText("—"); // nothing to measure yet
  await mock(page, "deliver()");
  await expect(page.locator(".transfer__phase")).toHaveText(vi.transfer.phase.transferring);
  await expect(page.locator(".transfer__percent")).toHaveText(/^\d+%$/);
  await expect(page).toHaveURL(/#\/chon$/, { timeout: 15_000 });
  await expect(page.locator(".sidebar__route")).toContainText("LAPTOP-KETOAN"); // the package's source machine
});

test("new machine: maps users, trims, picks the conflict policy and an app strategy from the table", async ({
  page,
}) => {
  await newMachineChoosing(page);
  await expect(button(page, vi.common.back)).toHaveCount(0); // the package is here; nothing to go back to
  await page.getByLabel(vi.select.conflict).selectOption("overwrite");

  await appButton(page, "MISA SME 2023").click();
  const methods = page.getByRole("dialog").locator(".select__strategy"); // radio labels
  await expect(methods).toHaveText([
    vi.select.strategy.copy_whole, // no winget id: no reinstall
    vi.select.strategy.manual_only,
    vi.select.strategy.skip,
  ]);
  await page.keyboard.press("Escape");

  await appButton(page, "Zalo").click();
  await page.getByRole("dialog").getByText(vi.select.strategy.manual_only).click();
  await expect(page.getByRole("dialog").getByRole("checkbox")).not.toBeChecked(); // its own registry key left behind
  await page.keyboard.press("Escape");

  await button(page, vi.common.continue).click();
  await expect(page).toHaveURL(/#\/kiem-tra$/);
  const plan = (await mock(page, "plan()")) as Plan & Apps;
  expect(plan.on_conflict).toBe("overwrite");
  expect(plan.user_map.map((u) => u.target_account)).toEqual(["lan", "minh"]);
  expect(plan.apps.find((a) => a.app === 1)!.strategy).toBe("manual_only");
});

test("old machine: no user mapping, sends with set_plan alone, then says to go on on the new machine", async ({
  page,
}) => {
  await page.goto("/#/chao-mung");
  await pick(page, vi.welcome.old);
  await button(page, vi.common.continue).click();
  await pick(page, "DESKTOP-MOI");
  await button(page, vi.connect.match).click();
  await expect(page).toHaveURL(/#\/quet$/);
  await expect(button(page, vi.common.continue)).toBeEnabled({ timeout: 15_000 });
  await button(page, vi.common.continue).click();

  await expect(page.locator(".sidebar__route")).toBeVisible({ timeout: 15_000 });
  await page.getByRole("button", { name: new RegExp(vi.select.section.users) }).click();
  await expect(page.getByText(vi.select.mapTo)).toHaveCount(0);
  await expect(page.getByLabel(vi.select.conflict)).toHaveCount(0);
  // Free space of the new machine, sent by it once paired (ADR 0011 mục 3).
  await expect(page.getByText(vi.select.free.replace("{drive}", "C").replace("{free}", "64 GB"))).toBeVisible();
  await button(page, vi.select.send).click();
  await sendEncrypted(page); // encrypted by default (ADR 0015 mục 7)

  await expect(page).toHaveURL(/#\/dang-gui$/);
  const plan = (await mock(page, "plan()")) as Plan;
  expect(plan.user_map).toEqual([]);
  await screen(page, vi.send.network.done, 30_000);
  await expect(page.getByText(vi.send.network.next)).toBeVisible();
});

test("old machine not paired yet: no free space shown, and the agent's refusal to send is shown", async ({ page }) => {
  await oldMachineChoosing(page);
  await expect(page.getByText(/trên máy mới còn trống/)).toHaveCount(0);
  await button(page, vi.select.send).click();
  await sendEncrypted(page);
  await expect(page.getByRole("alert")).toHaveText("Chưa ghép đôi với máy mới.");
  await expect(page).toHaveURL(/#\/chon$/);
});

test("old machine writing to a drive: export after choosing, encrypted by default", async ({ page }) => {
  await oldMachineChoosing(page, "drive");
  await button(page, vi.select.export).click();
  await exportEncrypted(page);
  await screen(page, vi.send.drive.done, 30_000);
  await expect(page.getByText(vi.send.drive.next)).toBeVisible();
});

test("a reload on Đang chuyển rebuilds it from get_manifest; the manifest is never stored", async ({ page }) => {
  await toPreflight(page);
  await button(page, vi.preflight.start).click();
  await expect(page).toHaveURL(/#\/dang-chuyen$/);
  const from = page.getByText(vi.transfer.from.replace("{name}", "LAPTOP-KETOAN"));
  await expect(from).toBeVisible();
  await page.reload();
  await expect(page).toHaveURL(/#\/dang-chuyen$/);
  await expect(from).toBeVisible(); // only get_manifest knows the source machine's name after a reload

  const stored = await page.evaluate(() =>
    [sessionStorage, localStorage].flatMap((s) => Object.keys(s).map((k) => `${k}=${s.getItem(k)}`)).join("\n"),
  );
  // Anything from the manifest body: a file name, a Wi-Fi profile, a SID, the source machine.
  for (const secret of ["Bao cao Q3", "VanPhong-5G", "S-1-5-21", "LAPTOP-KETOAN", "Software\\Zalo"])
    expect(stored, secret).not.toContain(secret);
});

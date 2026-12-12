// Walks the wizard on the mock backend the way a user would, calling `visit` on every screen and sheet.
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { expect, type Page } from "@playwright/test";

export const vi = JSON.parse(readFileSync(new URL("../src/i18n/vi.json", import.meta.url), "utf8"));

/** Which machine this is: old/new over the network, or the drive's export/import. */
export type Path = "old" | "new" | "drive-export" | "drive-import";

/** Screens and sheets in walk order; the number prefixes screenshot names. */
export const STOPS = [
  "chao-mung",
  "ket-noi",
  "quet",
  "dang-nhan",
  "chon",
  "chon-sheet",
  "xuat-sheet",
  "dang-gui",
  "gui-xong",
  "kiem-tra",
  "dang-chuyen",
  "hoan-tat",
  "hoan-tac-sheet",
  "hoan-tac",
  "cai-dat",
  "nhat-ky",
] as const;
export type Stop = (typeof STOPS)[number];

/** The dev-only handle on the mock agent (src/ipc/index.ts). */
export const mock = (page: Page, run: string) => page.evaluate(`globalThis.__tosMock.${run}`);

export const button = (page: Page, name: string) => page.getByRole("button", { name, exact: true });
/** An app row on Chọn: a button named by its visible text, which starts with the app name. */
export const appButton = (page: Page, app: string) => page.getByRole("button", { name: new RegExp(`^${app}\\s`) });

/** Pick a radio by clicking its card or label, as a user does (the input itself sits under the card). */
export async function pick(page: Page, name: string) {
  await page.getByText(name, { exact: true }).click();
  await expect(page.getByRole("radio", { name })).toBeChecked();
}

/**
 * The URL changes before React renders the new screen (on `hashchange`), and the old screen can share a button
 * with it ("Tiếp tục"). Wait for the new screen's title, or a visit may measure the old screen's controls just
 * before they are replaced (seen on CI: the High Contrast Tab check lost two controls on Cài đặt).
 */
export async function screen(page: Page, title: string, timeout?: number) {
  await expect(page.locator("#panel-title")).toHaveText(title, { timeout });
}

/** A package password made for this run (never a fixed value in the tests). */
export const newPassword = () => `tos-${randomBytes(9).toString("base64url")}`;

/** Every console line of the page, to check that no password reaches it. */
export function consoleLines(page: Page) {
  const lines: string[] = [];
  page.on("console", (m) => lines.push(m.text()));
  page.on("pageerror", (e) => lines.push(String(e)));
  return lines;
}

/** Nothing of `secret` in browser storage, the URL, the page or the console (ADR 0015 mục 7, ADR 0018 mục 1). */
export async function leftNowhere(page: Page, secret: string, lines: string[]) {
  const kept = await page.evaluate(() => {
    const all = (s: Storage) => Object.keys(s).map((k) => `${k}=${s.getItem(k)}`);
    const values = [...document.querySelectorAll("input")].map((i) => i.value);
    return [...all(sessionStorage), ...all(localStorage), location.href, document.documentElement.outerHTML, ...values];
  });
  expect(kept.filter((s) => s.includes(secret))).toEqual([]);
  expect(lines.filter((s) => s.includes(secret))).toEqual([]);
}

/** Old machine, drive: the export sheet is open; give it a password (twice) and write the package. */
export const exportEncrypted = (page: Page, password = newPassword(), visit?: () => Promise<void>) =>
  encrypted(page, vi.export.title, vi.select.export, password, visit);

/** Old machine, network: the send sheet is open; give it a password (twice) and send the package. */
export const sendEncrypted = (page: Page, password = newPassword(), visit?: () => Promise<void>) =>
  encrypted(page, vi.sendSheet.title, vi.select.send, password, visit);

async function encrypted(page: Page, title: string, submit: string, password: string, visit?: () => Promise<void>) {
  const sheet = page.getByRole("dialog", { name: title });
  await expect(sheet).toBeVisible();
  await sheet.getByLabel(vi.export.password, { exact: true }).fill(password);
  await sheet.getByLabel(vi.export.passwordAgain).fill(password);
  await visit?.();
  await sheet.getByRole("button", { name: submit, exact: true }).click();
  return password;
}

/** Old or new machine: what the walk does after Chào mừng (ADR 0011 mục 3). */
const isOld = (path: Path) => path === "old" || path === "drive-export";

export async function walk(page: Page, path: Path, visit: (stop: Stop) => Promise<void> = async () => {}) {
  const link = path.startsWith("drive") ? "drive" : "network";
  await page.goto("/#/chao-mung");
  await expect(button(page, vi.common.continue)).toBeEnabled(); // `hello` answered
  await mock(page, "hold()"); // the new machine's package waits until the walk has seen Đang nhận
  await pick(page, vi.welcome[link === "drive" ? "drive" : path]);
  if (link === "drive") {
    await pick(page, vi.welcome[path === "drive-export" ? "driveExport" : "driveImport"]);
    await page.getByLabel(vi.welcome.driveDir).fill("E:\\TransferOS");
  }
  await visit("chao-mung");
  await button(page, vi.common.continue).click();

  if (link === "network") {
    await expect(page).toHaveURL(/#\/ket-noi$/);
    if (path === "old") await pick(page, "DESKTOP-MOI");
    await expect(page.getByRole("heading", { name: vi.connect.pairTitle })).toBeVisible();
    await visit("ket-noi");
    await button(page, vi.connect.match).click();
  }

  if (isOld(path)) {
    await expect(page).toHaveURL(/#\/quet$/);
    await screen(page, vi.scan.title);
    await expect(button(page, vi.common.continue)).toBeEnabled({ timeout: 15_000 });
    await visit("quet");
    await button(page, vi.common.continue).click();
  } else {
    await expect(page).toHaveURL(/#\/dang-nhan$/);
    await screen(page, vi.receive[link].title);
    await visit("dang-nhan");
    await mock(page, "deliver()");
  }

  await expect(page).toHaveURL(/#\/chon$/, { timeout: 15_000 });
  await expect(page.locator(".sidebar__route")).toBeVisible({ timeout: 15_000 }); // Chọn titles its panel by section
  const next = isOld(path) ? (link === "drive" ? vi.select.export : vi.select.send) : vi.common.continue;
  await expect(button(page, next)).toBeEnabled({ timeout: 15_000 });
  await visit("chon");
  await appButton(page, "Zalo").click();
  await expect(page.getByRole("dialog")).toBeVisible();
  await visit("chon-sheet");
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toBeHidden();
  await button(page, next).click();
  // The old machine's package sheet (kind and password, ADR 0015 mục 7): written to the drive, or sent.
  if (path === "drive-export") await exportEncrypted(page, undefined, () => visit("xuat-sheet"));
  if (path === "old") await sendEncrypted(page, undefined, () => visit("xuat-sheet"));

  if (isOld(path)) {
    await expect(page).toHaveURL(/#\/dang-gui$/);
    await screen(page, vi.send[link].title);
    await expect(page.locator(".transfer__percent")).not.toHaveText("—");
    await button(page, vi.transfer.pause).click();
    await expect(page.getByRole("heading", { name: vi.transfer.paused })).toBeVisible();
    await visit("dang-gui"); // paused, so sending cannot finish mid-visit
    await button(page, vi.transfer.resume).click();
    await screen(page, vi.send[link].done, 30_000);
    await expect(page.getByText(vi.send[link].next)).toBeVisible();
    await visit("gui-xong");
  } else {
    await expect(page).toHaveURL(/#\/kiem-tra$/);
    await screen(page, vi.preflight.title);
    await expect(page.locator(".preflight__item").first()).toBeVisible(); // agent's preflight answered
    await visit("kiem-tra");
    await button(page, vi.preflight.start).click();

    await expect(page).toHaveURL(/#\/dang-chuyen$/);
    await screen(page, vi.transfer.title);
    await expect(page.locator(".transfer__percent")).not.toHaveText("0%");
    await button(page, vi.transfer.pause).click();
    await expect(page.getByRole("heading", { name: vi.transfer.paused })).toBeVisible();
    const percent = await page.locator(".transfer__percent").textContent();
    await visit("dang-chuyen"); // paused, so the transfer cannot move on to Hoàn tất mid-visit
    await expect(page.locator(".transfer__percent")).toHaveText(percent!);
    await button(page, vi.transfer.resume).click();

    await expect(page).toHaveURL(/#\/hoan-tat$/, { timeout: 30_000 });
    await expect(page.getByRole("heading", { name: vi.done.title })).toBeVisible();
    await expect(page.getByRole("checkbox")).toHaveCount(4); // manual_tasks of the mock report
    // Launch checks of the two apps copied whole (ADR 0014 mục 9): one did not open, with the hint for its code.
    const launch = page.getByRole("region", { name: vi.done.launch.title });
    await expect(launch.locator("li")).toHaveCount(2);
    await expect(launch.locator('li[data-passed="false"]')).toContainText(`MISA SME 2023: ${vi.done.launch.failed}`);
    await expect(launch.locator('li[data-passed="false"]')).toContainText(vi.done.launch.hint.missingDll);
    await expect(launch.locator('li[data-passed="true"]')).toContainText(`Git: ${vi.done.launch.passed}`);
    await expect(launch.locator('li[data-passed="true"]')).toContainText(vi.done.launch.hint.running);
    await visit("hoan-tat");
    await button(page, vi.done.undo).click();
    await expect(page.getByRole("dialog")).toBeVisible();
    await visit("hoan-tac-sheet");
    await page.getByRole("dialog").getByRole("button", { name: vi.done.undoConfirm, exact: true }).click();
    await expect(page.getByRole("heading", { name: vi.done.undone })).toBeVisible({ timeout: 15_000 });
    await visit("hoan-tac");
  }

  await button(page, vi.app.settings).click();
  await expect(page).toHaveURL(/#\/cai-dat$/);
  await screen(page, vi.settings.title);
  await expect(page.getByRole("tabpanel", { name: vi.settings.tabSettings })).toBeVisible();
  await visit("cai-dat");
  await page.getByRole("tab", { name: vi.settings.tabLog }).click();
  await expect(page.getByRole("tabpanel", { name: vi.settings.tabLog })).toBeVisible();
  await visit("nhat-ky");
}

/** Old machine on Chọn after a scan, paired over the network (`link` network) or writing to a drive. */
export async function oldMachineChoosing(page: Page, link: "network" | "drive" = "network") {
  await page.addInitScript((l) => {
    sessionStorage.setItem("tos.role", "source");
    sessionStorage.setItem("tos.link", l);
    sessionStorage.setItem("tos.drive_dir", "E:\\TransferOS");
  }, link);
  await page.goto("/#/chon");
  await expect(page.locator(".sidebar__route")).toBeVisible({ timeout: 15_000 });
}

export const HELD = 1796083200;

/** Old machine paired over the network, on Chọn; the new machine holds one pre-sync from `host` (may be ""). */
export async function oldPairedChoosing(page: Page, host: string) {
  await page.goto("/#/chao-mung");
  await mock(
    page,
    `setBaseCandidates([{ package_id: "b1", created_unix: ${HELD}, source_hostname: ${JSON.stringify(host)} }])`,
  );
  await pick(page, vi.welcome.old);
  await button(page, vi.common.continue).click();
  await pick(page, "DESKTOP-MOI");
  await button(page, vi.connect.match).click();
  await expect(page).toHaveURL(/#\/quet$/);
  await expect(button(page, vi.common.continue)).toBeEnabled({ timeout: 15_000 });
  await button(page, vi.common.continue).click();
  await expect(page.locator(".sidebar__route")).toBeVisible({ timeout: 15_000 });
}

/** New machine on Chọn: the package came over the network (`package_ready`, then `get_manifest`). */
export async function newMachineChoosing(page: Page) {
  await page.addInitScript(() => {
    sessionStorage.setItem("tos.role", "target");
    sessionStorage.setItem("tos.link", "network");
  });
  await page.goto("/#/dang-nhan");
  await screen(page, vi.receive.network.title);
  await mock(page, "deliver()");
  await expect(page).toHaveURL(/#\/chon$/, { timeout: 15_000 });
  await expect(page.locator(".sidebar__route")).toBeVisible({ timeout: 15_000 });
}

/**
 * Tab through the whole screen: every focusable control is reached and shows a focus ring.
 * Radios count once per group (Tab lands on the checked one), as do roving-tabindex tabs.
 */
export async function checkTabOrder(page: Page) {
  const expected: string[] = await page.evaluate(() => {
    const modal = document.querySelector("dialog[open]");
    const all = [...document.querySelectorAll<HTMLElement>("a[href],button,input,select,textarea,[tabindex]")];
    return all
      .filter((el) => {
        if ((el as HTMLButtonElement).disabled || el.tabIndex < 0) return false;
        if (modal ? !modal.contains(el) : el.closest("dialog")) return false;
        const box = (el.closest(".choice") ?? el).getBoundingClientRect();
        if (box.width === 0 || box.height === 0) return false;
        const r = el as HTMLInputElement;
        if (r.type === "radio" && !r.checked && document.querySelector(`input[name="${r.name}"]:checked`)) return false;
        return true;
      })
      .map((el, i) => (el.dataset.tabCheck = String(i)));
  });
  await page.evaluate(() => (document.activeElement as HTMLElement | null)?.blur());

  const reached = new Set<string>();
  const unringed: string[] = [];
  for (let i = 0; i < 2 * expected.length + 10 && reached.size < expected.length; i++) {
    await page.keyboard.press("Tab");
    const f = await page.evaluate(() => {
      const el = document.activeElement as HTMLElement | null;
      if (!el || el === document.body) return null;
      const s = getComputedStyle(el.closest(".choice") ?? el);
      const ring = (s.outlineStyle !== "none" && s.outlineWidth !== "0px") || s.boxShadow !== "none";
      return { id: el.dataset.tabCheck ?? "", ring, name: el.getAttribute("aria-label") ?? el.textContent?.trim() };
    });
    if (!f) continue;
    if (f.id) reached.add(f.id); // untagged: e.g. a scroll area Chrome makes focusable when it holds no control
    if (!f.ring) unringed.push(f.name ?? f.id);
  }
  expect(
    expected.filter((id) => !reached.has(id)),
    "controls Tab never reaches",
  ).toEqual([]);
  expect(unringed, "controls focused without a visible ring").toEqual([]);
}

// Walks the wizard on the mock backend the way a user would, calling `visit` on every screen and sheet.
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
  "chon",
  "chon-sheet",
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
async function screen(page: Page, title: string) {
  await expect(page.locator("#panel-title")).toHaveText(title);
}

export async function walk(page: Page, path: Path, visit: (stop: Stop) => Promise<void> = async () => {}) {
  await page.goto("/#/chao-mung");
  await expect(button(page, vi.common.continue)).toBeEnabled(); // `hello` answered
  const role = path.startsWith("drive") ? "drive" : path;
  await pick(page, vi.welcome[role]);
  if (path.startsWith("drive")) {
    const job = path === "drive-export" ? "driveExport" : "driveImport";
    await pick(page, vi.welcome[job]);
    await page.getByLabel(vi.welcome.driveDir).fill("E:\\TransferOS");
  }
  await visit("chao-mung");
  await button(page, vi.common.continue).click();

  if (!path.startsWith("drive")) {
    await expect(page).toHaveURL(/#\/ket-noi$/);
    if (path === "old") await pick(page, "DESKTOP-MOI");
    await expect(page.getByRole("heading", { name: vi.connect.pairTitle })).toBeVisible();
    await visit("ket-noi");
    await button(page, vi.connect.match).click();
  }

  await expect(page).toHaveURL(/#\/quet$/);
  await screen(page, vi.scan.title);
  await expect(button(page, vi.common.continue)).toBeEnabled({ timeout: 15_000 });
  await visit("quet");
  await button(page, vi.common.continue).click();

  await expect(page).toHaveURL(/#\/chon$/);
  await expect(page.locator(".sidebar__route")).toBeVisible({ timeout: 15_000 }); // Chọn titles its panel by section
  await expect(button(page, vi.common.continue)).toBeEnabled({ timeout: 15_000 });
  await visit("chon");
  await appButton(page, "Zalo").click();
  await expect(page.getByRole("dialog")).toBeVisible();
  await visit("chon-sheet");
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toBeHidden();
  await button(page, vi.common.continue).click();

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
  await expect(page.getByRole("checkbox")).toHaveCount(3); // manual_tasks of the mock report
  await visit("hoan-tat");
  await button(page, vi.done.undo).click();
  await expect(page.getByRole("dialog")).toBeVisible();
  await visit("hoan-tac-sheet");
  await page.getByRole("dialog").getByRole("button", { name: vi.done.undoConfirm, exact: true }).click();
  await expect(page.getByRole("heading", { name: vi.done.undone })).toBeVisible({ timeout: 15_000 });
  await visit("hoan-tac");

  await button(page, vi.app.settings).click();
  await expect(page).toHaveURL(/#\/cai-dat$/);
  await screen(page, vi.settings.title);
  await expect(page.getByRole("tabpanel", { name: vi.settings.tabSettings })).toBeVisible();
  await visit("cai-dat");
  await page.getByRole("tab", { name: vi.settings.tabLog }).click();
  await expect(page.getByRole("tabpanel", { name: vi.settings.tabLog })).toBeVisible();
  await visit("nhat-ky");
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

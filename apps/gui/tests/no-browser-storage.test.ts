// ADR 0018 mục 1: nothing of a transfer may end up in the WebView2 data folder, so the app keeps no state in
// browser storage. Screen state lives in src-tauri (src/uiState.ts); only the mock (not in Tauri builds) may use
// sessionStorage. Run: npm test
import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join, relative, sep } from "node:path";

const SRC = join(import.meta.dirname, "..", "src");
const ALLOWED = new Set(["ipc/mock.ts"]);
const STORAGE = /\b(sessionStorage|localStorage|indexedDB|IDBFactory|caches\.open)\b/;

function sources(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = join(dir, e.name);
    if (e.isDirectory()) return sources(p);
    return /\.(ts|tsx)$/.test(e.name) ? [p] : [];
  });
}

test("no browser storage in src/ outside the mock", () => {
  const files = sources(SRC);
  assert.ok(files.length > 20, "src/ was read");
  const found = files
    .map((f) => relative(SRC, f).split(sep).join("/"))
    .filter((rel) => !ALLOWED.has(rel))
    .filter((rel) => STORAGE.test(readFileSync(join(SRC, rel), "utf8")));
  assert.deepEqual(found, []);
});

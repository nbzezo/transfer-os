// ADR 0018 mục 1: the mock backend never runs in the real app. A UI built without the Tauri CLI carries the mock;
// inside Tauri, outside the dev server and without an explicit VITE_TOS_BACKEND=mock, it is refused.
// Run: npm test
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { mockAllowed } from "../src/ipc/select.ts";

test("mock is allowed in the browser, the dev server and explicit mock builds only", () => {
  const cases: [boolean, boolean, string | undefined, boolean][] = [
    // inTauri, dev, VITE_TOS_BACKEND, allowed
    [false, false, undefined, true], // Playwright / browser preview
    [false, true, undefined, true], // npm run dev
    [true, true, undefined, true], // tauri dev
    [true, true, "mock", true], // tauri dev with the mock
    [true, false, "mock", true], // deliberate mock build
    [true, false, undefined, false], // release packed from a UI built without the Tauri CLI
    [true, false, "agent", false],
    [true, false, "", false],
  ];
  for (const [inTauri, dev, backend, allowed] of cases) {
    assert.equal(mockAllowed({ inTauri, dev, backend }), allowed, JSON.stringify({ inTauri, dev, backend }));
  }
});

test("ipc/index.ts creates the mock only when it is allowed", () => {
  const src = readFileSync(join(import.meta.dirname, "..", "src", "ipc", "index.ts"), "utf8");
  assert.match(src, /mockAllowed\(\{ inTauri: isTauri\(\)/);
  const created = src.match(/^const mock = (.*)$/m);
  assert.ok(created, "const mock = ... not found");
  assert.match(created[1], /^useMock && !mockRefused \? mockBackend\(\) : null;$/);
  // mockBackend() is called nowhere else.
  assert.equal(src.match(/mockBackend\(\)/g)?.length, 1);
});

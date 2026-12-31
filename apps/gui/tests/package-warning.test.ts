// ADR 0008 §5: unencrypted package warning on Kiểm tra. Run: npm test
// No component test harness yet (Playwright is P3-7): this checks the flow decision and the strings.
import { test } from "node:test";
import assert from "node:assert/strict";
import { writesPackage } from "../src/screens/chao-mung/role.ts";
import vi from "../src/i18n/vi.json" with { type: "json" };

test("warning shows when the package is written to disk", () => {
  assert.equal(writesPackage("source", "drive"), true, "old machine exports to a drive");
  assert.equal(writesPackage("target", "network"), true, "new machine receives over the network");
});

test("no warning when nothing is written here", () => {
  assert.equal(writesPackage("source", "network"), false, "old machine sends over the network");
  assert.equal(writesPackage("target", "drive"), false, "new machine reads a package already on the drive");
});

test("warning text names the risk and what to do", () => {
  const w = vi.preflight.packageWarning;
  assert.match(w.title, /chưa được mã hóa/);
  for (const text of [w.drive, w.network, w.send]) {
    assert.match(text, /mật khẩu Wi-Fi/);
    assert.match(text, /token/);
    assert.match(text, /Giữ ổ cẩn thận/);
    assert.match(text, /xóa gói/);
  }
});

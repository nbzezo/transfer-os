// Launch check results on Hoàn tất (P5-6, ADR 0014 mục 9). Run: npm test
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import type { AppResult, LaunchOutcome, Report } from "../src/ipc/types.ts";
import { codeText, launchHint, launchPassed, launchRows } from "../src/screens/hoan-tat/launch.ts";

const vi = JSON.parse(readFileSync(new URL("../src/i18n/vi.json", import.meta.url), "utf8"));
const text = (key: string) => key.split(".").reduce((node, k) => node?.[k], vi);

const exited = (code: number): LaunchOutcome => ({ status: "exited", code });
const failed = (win32: number): LaunchOutcome => ({ status: "start_failed", win32 });

test("passed is running at the timeout or exiting with 0; anything else did not pass", () => {
  assert.equal(launchPassed({ status: "running" }), true);
  assert.equal(launchPassed(exited(0)), true);
  for (const l of [exited(1), exited(0xc0000135), exited(0xc000007b), failed(740), failed(2), failed(1460)]) {
    assert.equal(launchPassed(l), false, JSON.stringify(l));
  }
});

test("each outcome reads with its own hint, and every hint key is in vi.json", () => {
  const cases: [LaunchOutcome, string, string?][] = [
    [{ status: "running" }, "running"],
    [exited(0), "exited"],
    [exited(0xc0000135), "missingDll"],
    [exited(0xc000007b), "badImage"],
    [exited(1), "exitedCode", "1"],
    [exited(0xc0000005), "exitedCode", "0xC0000005"],
    [failed(740), "elevation"],
    [failed(2), "notFound"],
    [failed(3), "notFound"],
    [failed(5), "denied"],
    [failed(87), "badPath"],
    [failed(193), "badFormat"],
    [failed(1460), "notClosed"],
    [failed(1006), "startFailed", "1006"],
  ];
  for (const [l, hint, code] of cases) {
    const h = launchHint(l);
    assert.equal(h.key, `done.launch.hint.${hint}`, JSON.stringify(l));
    assert.equal(h.vars?.code, code, JSON.stringify(l));
    assert.equal(typeof text(h.key), "string", h.key);
    if (code) assert.match(text(h.key), /\{code\}/, h.key);
  }
});

test("the NTSTATUS codes count only as exit codes, 740 only as a start failure", () => {
  // Same numbers on the other variant fall to the generic hints, not to the runtime or admin ones.
  assert.equal(launchHint(failed(0xc0000135)).key, "done.launch.hint.startFailed");
  assert.equal(launchHint(failed(0xc000007b)).key, "done.launch.hint.startFailed");
  assert.equal(launchHint(exited(740)).key, "done.launch.hint.exitedCode");
});

test("codes show as Windows writes them", () => {
  assert.equal(codeText(5), "5");
  assert.equal(codeText(1460), "1460");
  assert.equal(codeText(0xc0000135), "0xC0000135");
  assert.equal(codeText(0x10000), "0x00010000");
});

test("rows come only from apps that were run, in report order; a report without apps has none", () => {
  const app = (id: number, name: string, launch?: LaunchOutcome | null): AppResult => ({
    app: id,
    name,
    outcome: "copied",
    attempts: 0,
    ...(launch === undefined ? {} : { launch }),
  });
  const report: Report = {
    package_id: "p",
    started_unix: 0,
    finished_unix: 0,
    results: [],
    manual_tasks: [],
    apps: [
      app(7, "Kế toán", exited(0xc0000135)),
      app(8, "Zalo"),
      app(9, "Git", { status: "running" }),
      app(10, "X", null),
    ],
  };
  assert.deepEqual(launchRows(report), [
    { app: 7, name: "Kế toán", passed: false, hint: { key: "done.launch.hint.missingDll" } },
    { app: 9, name: "Git", passed: true, hint: { key: "done.launch.hint.running" } },
  ]);
  const { apps: _, ...old } = report;
  assert.deepEqual(launchRows(old), []);
  assert.deepEqual(launchRows(undefined), []);
});

// Node tests for what a scan found: grades, and what can be done about each finding.
//   node --test 'tests/uq/*.test.mjs'
import assert from "node:assert/strict";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { loadLogic } from "./load-logic.mjs";

const pageDir = join(dirname(fileURLToPath(import.meta.url)), "../../uq/pages/oysterav-security");
const scripts = new Map();
const core = loadLogic(join(pageDir, "logic.js"), scripts);
const logic = { ...core, ...loadLogic(join(pageDir, "reports.js"), scripts) };
const plain = (v) => JSON.parse(JSON.stringify(v));

test("scanOutcome: graded findings, notes hidden, Quarantine only where it can work", () => {
  const findings = [
    { pack: "rkhunter", path: "system", threat_name: "rkhunter-warning", severity: "medium", note: "No installed package explains this change." },
    { pack: "rkhunter", path: "/usr/bin/ls", threat_name: "rkhunter-warning", severity: "info", note: "Changed by a package update (coreutils)." },
    { pack: "clamav", path: "/home/me/.local/share/oysterav/runtime/x/rfxn.yara", threat_name: "Html.Downloader.Satan", severity: "info", resolved: true, can_quarantine: false },
    { pack: "clamav", path: "/home/me/bad.exe", threat_name: "Win.Trojan.X", severity: "high", can_quarantine: true },
    { pack: "clamav", path: "/home/me/odd.doc", threat_name: "Sanesecurity.Badmacro.UNOFFICIAL", severity: "medium", can_quarantine: true },
    { pack: "maldet", path: "/usr/bin/x", threat_name: "{HEX}y", severity: "high", can_quarantine: false, note: "Can't be quarantined: it is a system program." }
  ];
  const done = logic.reduceScan(logic.startScan("scan", "x"), { event: "result", findings, pack_errors: [], clean: false, state: "completed" });
  const o = plain(logic.scanOutcome(done, { code: 1 }));
  assert.equal(o.message, "2 threats found. 2 more to check.");
  assert.equal(o.threatCount, 2);
  assert.deepEqual(o.threats.map((t) => t.grade), ["Threat", "Threat", "Suspicious", "Suspicious"], "threats first, notes left out");
  assert.deepEqual(o.threats.map((t) => t.canQuarantine), [true, false, false, true]);
  assert.equal(o.threats[1].note, "Can't be quarantined: it is a system program.");
  const notes = logic.reduceScan(logic.startScan("scan", "x"), { event: "result", findings: findings.slice(1, 3), pack_errors: [], state: "completed" });
  assert.deepEqual(plain(logic.scanOutcome(notes, { code: 0 })), { message: "No threats found.", failed: false, threatCount: 0, threats: [] });
  const old = plain(logic.findings({ findings: [{ pack: "clamav", path: "/a", threat_name: "T" }, { pack: "rkhunter", path: "system", threat_name: "w" }] }));
  assert.deepEqual(old.map((f) => [f.grade, f.canQuarantine]), [["Threat", false], ["Suspicious", false]], "scans saved before grading");
});

test("a finding says what can be done about it, and leaves the list once it is", () => {
  const rows = plain(logic.findings({ findings: [
    { pack: "rkhunter", path: "/usr/bin/cat", severity: "medium", ref: "1a2b3c4d5e6f", repair_package: "coreutils" },
    { pack: "rkhunter", path: "system", severity: "low", ref: "aaaaaaaaaaaa" },
    { pack: "rkhunter", path: "system", severity: "low", ref: "bbbbbbbbbbbb" }
  ] }));
  assert.deepEqual(rows.map((f) => [f.ref, f.canRepair]), [["1a2b3c4d5e6f", true], ["aaaaaaaaaaaa", false], ["bbbbbbbbbbbb", false]]);
  const outcome = { message: "", failed: false, threatCount: 0, threats: rows };
  assert.equal(logic.withoutFinding(outcome, "aaaaaaaaaaaa").threats.length, 2);
  assert.deepEqual(plain(logic.withoutFinding(outcome, "checks")).threats.map((f) => f.ref), ["1a2b3c4d5e6f"]);
  assert.equal(logic.withoutFinding({ ...outcome, threats: [rows[0]] }, rows[0].ref).message, "Everything found is dealt with.");
  assert.equal(logic.withoutFinding(null, "checks"), null, "no scan was run from this page");
  for (const good of [["undo", "1a2b3c4d5e6f"], ["quarantine", "threats"]]) assert.equal(logic.argsProblem("finding-do", good), "");
  for (const bad of [["remove", "checks"], ["approve", "all"], ["approve", "1A2B3C4D5E6F"]]) assert.notEqual(logic.argsProblem("finding-do", bad), "");
});

test("what oysterAV removed by itself: named by its file, and only with a usable name", () => {
  const removed = loadLogic(join(pageDir, "removed.js"), scripts);
  const rows = plain(removed.rows([
    { id: "0a1b2c3d4e5f", at: "2026-12-22T00:35:57", path: "/home/me/a.exe", threat: "Win.X", source: "scheduled scan", stopped: 0 },
    { id: "; rm", path: "/x" }, null
  ]));
  assert.deepEqual(rows.map((r) => [r.ref, r.title, r.threat]), [["0a1b2c3d4e5f", "a.exe", "Win.X"]]);
  assert.match(rows[0].detail, /^Found by a scheduled scan on 2026-12-22/);
  assert.deepEqual(plain(removed.rows(undefined)), []);
});

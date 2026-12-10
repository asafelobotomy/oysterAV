// The System tab's threat check-up card: reports.js parseCheckup against `oyst-cli check run`.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { loadLogic } from "./load-logic.mjs";
import { parseToml } from "./toml-lite.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const pageDir = join(here, "../../uq/pages/oysterav-security");
const scripts = new Map();
const core = loadLogic(join(pageDir, "logic.js"), scripts);
const reports = loadLogic(join(pageDir, "reports.js"), scripts);
const fixture = (name) => JSON.parse(readFileSync(join(here, "fixtures", name), "utf8"));
const plain = (v) => JSON.parse(JSON.stringify(v));
const ok = (output) => ({ code: 0, output });

test("parseCheckup lists what needs a look, with Switch off and Put back actions", () => {
  const c = plain(reports.parseCheckup(ok(fixture("check.json"))));
  assert.equal(c.ok, true);
  assert.equal(c.summary, "1 start-up item, 0 running programs, 0 AUR packages and 0 browser extensions checked: 1 needs a look.");
  const item = c.rows[0];
  assert.equal(item.group, "Starts on its own");
  assert.equal(item.text, "Look at this");
  assert.match(item.action, /^startup-off-[0-9a-f]{12}$/);
  assert.equal(c.rows[1].group, "Rootkit check");
  assert.equal(c.rows[1].action, "");
  assert.equal(c.off.length, 1);
  assert.match(c.off[0].action, /^startup-on-[0-9a-f]{12}$/);
  // Both actions pass the page's own pattern for harden-set.
  assert.equal(core.argsProblem("harden-set", [item.action]), "");
  assert.equal(core.argsProblem("harden-set", [c.off[0].action]), "");
});

test("parseCheckup drops actions and ids that don't match, and refuses bad output", () => {
  const odd = plain(reports.parseCheckup(ok({
    rows: [{ group: "startup", title: "x", state: "<b>", action: "startup-off-../../x" }],
    switched_off: [{ id: "../etc", name: "bad" }, { id: "0123456789ab", name: "good" }],
    counts: {},
    startup_total: 2,
    process_total: 5,
  })));
  assert.equal(odd.rows[0].state, "info");
  assert.equal(odd.rows[0].action, "");
  assert.deepEqual(odd.off.map((o) => o.title), ["good"]);
  assert.equal(odd.summary, "2 start-up items, 5 running programs, 0 AUR packages and 0 browser extensions checked: nothing looks like malware.");
  assert.equal(reports.parseCheckup(ok({})).ok, false);
});

test("page.toml declares the check command and widens harden-set", () => {
  const page = parseToml(readFileSync(join(pageDir, "page.toml"), "utf8"));
  const check = page.command.find((c) => c.id === "check");
  assert.deepEqual(check.argv, ["/usr/bin/oyst-cli", "check", "run", "--json"]);
  assert.ok(page.command.length <= 64);
  const pattern = new RegExp(page.command.find((c) => c.id === "harden-set").args[0].pattern);
  assert.ok(pattern.test("startup-off-0123456789ab"));
  assert.ok(pattern.test("startup-on-0123456789ab"));
  assert.ok(!pattern.test("startup-off-0123456789abc"));
});

test("parseCheckup offers Tighten and Put back for permissions and Flatpak apps", () => {
  const c = plain(reports.parseCheckup(ok({
    rows: [
      { group: "permissions", title: "/h/.ssh/id", state: "warn", action: "perm-fix-0123456789ab" },
      { group: "apps", title: "org.x.App", state: "warn", action: "flatpak-tight-0123456789ab" },
      { group: "apps", title: "evil", state: "warn", action: "flatpak-tight-; rm" },
    ],
    switched_off: [],
    undo: [
      { title: "id", detail: "/h/.ssh/id", action: "perm-undo-0123456789ab" },
      { title: "bad", action: "startup-off-0123456789ab" },
    ],
    counts: { warn: 3 },
  })));
  assert.deepEqual(c.rows.map((r) => r.group), ["File permissions", "Flatpak apps", "Flatpak apps"]);
  assert.deepEqual(c.rows.map((r) => r.action), ["perm-fix-0123456789ab", "flatpak-tight-0123456789ab", ""]);
  assert.deepEqual(c.off.map((o) => o.action), ["perm-undo-0123456789ab"]);
  for (const a of ["perm-fix-0123456789ab", "flatpak-undo-0123456789ab"])
    assert.equal(core.argsProblem("harden-set", [a]), "");
});

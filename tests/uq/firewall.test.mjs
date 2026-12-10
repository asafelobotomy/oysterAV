// Node tests for the Firewall tab's helpers (firewall.js) and its commands in page.toml.
//   node --test 'tests/uq/*.test.mjs'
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
const Logic = loadLogic(join(pageDir, "logic.js"), scripts);
const fw = loadLogic(join(pageDir, "firewall.js"), scripts);
const manifest = parseToml(readFileSync(join(pageDir, "page.toml"), "utf8"));
const fixture = (name) => JSON.parse(readFileSync(join(here, "fixtures", name), "utf8"));
const plain = (v) => JSON.parse(JSON.stringify(v));
const ok = (output) => ({ code: 0, output });
const command = (id) => manifest.command.find((c) => c.id === id);

test("firewall: the overview of a UFW computer reads as the cards show it", () => {
  const f = fw.parseFirewall(ok(fixture("firewall.json")));
  assert.equal(f.ok, true);
  assert.equal(f.backend, "ufw");
  assert.equal(f.statusText, "On · UFW 0.36.2");
  assert.deepEqual(plain(f.defaults), { incoming: "deny", outgoing: "allow", routed: "deny" });
  const titles = f.rules.map((r) => r.title);
  assert.ok(titles.includes("Allow 22/tcp"));
  assert.ok(titles.includes("Allow 1714–1764/udp"));
  const db = f.rules.find((r) => r.port === "3306");
  assert.equal(db.title, "Block 3306/tcp");
  assert.equal(db.detail, "Incoming · from 192.168.1.0/24");
  assert.equal(db.editable, true);
  const eth = f.rules.find((r) => r.port === "80");
  assert.equal(eth.removable, false, "a rule bound to one network card is changed in a terminal");
});

test("firewall: off, missing, both running, and a failed read", () => {
  const base = fixture("firewall.json");
  assert.equal(fw.parseFirewall(ok({ ...base, on: false, active: "none" })).statusText, "Off · UFW");
  assert.equal(fw.parseFirewall(ok({ ...base, backend: "none", active: "none" })).statusText, "Not installed");
  assert.equal(fw.parseFirewall(ok({ ...base, backend: "none", active: "nft-direct" })).handMade, true);
  const both = fw.parseFirewall(ok({ ...base, conflict: true, installed: { ufw: true, firewalld: true } }));
  assert.equal(both.conflict, true);
  assert.equal(both.bothInstalled, true);
  const bad = fw.parseFirewall({ code: 1, error: "exit code 1: boom" });
  assert.equal(bad.ok, false);
  assert.match(bad.problem, /boom/);
  assert.equal(fw.parseFirewall(ok({ nonsense: 1 })).ok, false);
  // Unknown policies and long junk don't reach the page as they are.
  const odd = fw.parseFirewall(ok({ ...base, defaults: { incoming: "<b>x</b>" }, version: "x".repeat(500) }));
  assert.equal(odd.defaults.incoming, "");
  assert.ok(odd.statusText.length < 40);
});

test("firewall: zones keep the default first and say which are in use", () => {
  const zones = [
    { name: "public", default: true, active: true, interfaces: ["wlan0"], services: ["ssh"], ports: ["8080/tcp"] },
    { name: "home", default: false, active: false, interfaces: [], services: [], ports: [] }
  ];
  const f = fw.parseFirewall(ok({ ...fixture("firewall.json"), backend: "firewalld", active: "firewalld", zones }));
  assert.deepEqual(f.zones.map((z) => z.label), ["public (default, in use)", "home"]);
  assert.deepEqual(plain(f.zones[0].services), ["ssh"]);
});

test("firewall: the rule form becomes the four values oyst-cli takes, and says what is wrong", () => {
  const blank = fw.fwForm(null);
  assert.deepEqual(plain(blank), { action: "allow", port: "", proto: "tcp", source: "" });
  assert.match(fw.fwFormProblem(blank), /Type a port/);
  const good = { action: "limit", port: " 22 ", proto: "tcp", source: "" };
  assert.equal(fw.fwFormProblem(good), "");
  assert.deepEqual(plain(fw.fwRuleArgs(good)), ["limit", "22", "tcp", "anywhere"]);
  assert.equal(Logic.argsProblem("fw-rule-add", fw.fwRuleArgs(good)), "");
  for (const port of ["0", "70000", "90:80", "22/tcp", "-1", "80,443"])
    assert.notEqual(fw.fwFormProblem({ ...good, port }), "", port);
  for (const source of ["192.168.1.0/24", "10.0.0.5", "fe80::1", "Anywhere"])
    assert.equal(fw.fwFormProblem({ ...good, source }), "", source);
  for (const source of ["my-laptop", "--from", "10.0.0.1 to any"])
    assert.notEqual(fw.fwFormProblem({ ...good, source }), "", source);
  // Changing a rule starts from it, and sends the old four values then the new four.
  const row = fw.parseFirewall(ok(fixture("firewall.json"))).rules.find((r) => r.port === "3306");
  const form = fw.fwForm(row);
  assert.deepEqual(plain(form), { action: "deny", port: "3306", proto: "tcp", source: "192.168.1.0/24" });
  const args = fw.fwRuleArgs(fw.fwForm(row)).concat(fw.fwRuleArgs({ ...form, source: "" }));
  assert.equal(Logic.argsProblem("fw-rule-change", args), "");
  assert.equal(fw.fwPortSpec(" 8080", "udp"), "8080/udp");
  assert.equal(Logic.argsProblem("fw-zone-port", ["add", "public", fw.fwPortSpec("8080", "udp")]), "");
});

test("firewall: every change asks first, shows a plan, and takes the same values as its plan", () => {
  for (const id of ["fw-turn", "fw-use", "fw-policy", "fw-rule-add", "fw-rule-remove", "fw-rule-change", "fw-zone-port", "fw-zone-service"]) {
    const c = command(id);
    assert.ok(c.confirm, `${id} asks first`);
    assert.equal(c.preview, `preview-${id}`);
    assert.deepEqual(plain(command(c.preview).args), plain(c.args));
    assert.ok(c.argv.includes("--confirm") && !c.argv.some((a) => /force/.test(a)), `${id} never forces`);
  }
  const read = command("firewall");
  assert.deepEqual(plain(read.watch.files), ["/etc/ufw/user.rules", "/etc/ufw/user6.rules", "/etc/ufw/ufw.conf", "/etc/default/ufw"]);
  assert.equal(read.confirm, undefined);
});

test("firewall check-up: rows, fix buttons and the blocked line", () => {
  const f = fw.parseFirewall(ok(fixture("firewall.json")));
  assert.deepEqual(plain(f.checks.map((c) => [c.id, c.state, c.text])), [
    ["fw:ipv6", "ok", "Good"],
    ["fw:incoming", "ok", "Good"],
    ["fw:routed", "ok", "Good"],
    ["fw:logging", "ok", "Good"],
    ["fw:open", "info", "Note"],
    ["dns:private", "info", "Note"],
    ["webrtc", "info", "Note"],
    ["browser:privacy", "info", "Note"],
    ["open:tcp/22", "info", "Note"],
    ["open:blocked", "ok", "Good"],
    ["leak:vpn", "info", "Note"],
    ["killswitch", "info", "Note"],
  ]);
  assert.deepEqual(plain(fw.fwFixes(f.checks)), ["dns-quad9", "webrtc-on", "killswitch-on", "browser-privacy-on"]);
  const pat = new RegExp(command("harden-set").args[0].pattern);
  for (const id of ["netid-on", "announce-off", "browser-dns-on", "browser-privacy-off", "dns-adguard"]) {
    assert.ok(pat.test(id), id);
  }
  assert.ok(!pat.test("dns-mullvad"), "Mullvad's DNS closed");
  assert.equal(f.blocked.readable, false);
  const weak = fixture("firewall.json");
  weak.checks = [
    { id: "fw:ssh", group: "Firewall", title: "SSH", state: "warn", action: "ssh-limit" },
    { id: "leak:dns", group: "VPN leaks", title: "DNS", state: "warn", action: "vpn-protect" },
    { id: "fw:ipv6", group: "Firewall", title: "IPv6", state: "bogus", action: "rm -rf /" },
    { id: "fw:incoming", group: "Firewall", title: "In", state: "warn", action: "fw-defaults" },
  ];
  weak.blocked = { readable: true, count: 3, top_ports: [{ port: "22/tcp", count: 2 }] };
  const w = fw.parseFirewall(ok(weak));
  assert.deepEqual(plain(w.checks.map((c) => c.action)), ["ssh-limit", "vpn-protect", "", "fw-defaults"]);
  assert.equal(w.checks[2].state, "unknown");
  // Buttons only for fixes the page's harden-set command accepts, in a fixed order.
  assert.deepEqual(plain(fw.fwFixes(w.checks)), ["fw-defaults", "ssh-limit", "vpn-protect"]);
  const pattern = new RegExp(command("harden-set").args[0].pattern);
  for (const id of fw.fwFixes(w.checks)) assert.ok(pattern.test(id));
  assert.equal(w.blocked.text, "3 connections blocked in the last 24 hours.");
  assert.equal(w.blocked.ports, "22/tcp (2)");
});

test("privacy fixes: one button per fix, a DNS chooser, and outcome lines", () => {
  const data = fixture("firewall.json");
  data.checks = [
    { id: "dns:private", group: "Privacy", title: "Private DNS", state: "info", action: "dns-quad9" },
    { id: "webrtc", group: "Privacy", title: "Browser IP leaks", state: "ok", action: "webrtc-off" },
    { id: "leak:dns", group: "VPN leaks", title: "DNS", state: "warn", action: "vpn-protect" },
    { id: "leak:tunnelvision", group: "VPN leaks", title: "Routes", state: "warn", action: "vpn-protect" },
    { id: "killswitch", group: "VPN leaks", title: "Kill switch", state: "info", action: "killswitch-on" },
  ];
  const f = fw.parseFirewall(ok(data));
  assert.deepEqual(plain(f.checks.map((c) => c.button)), [true, true, false, true, true]);
  assert.deepEqual(plain(f.checks.map((c) => c.chooser)), [true, false, false, false, false]);
  assert.equal(f.checks[4].actionLabel, "Turn the kill switch on");
  const pattern = new RegExp(command("harden-set").args[0].pattern);
  for (const id of Object.keys(fw.FW_FIXES)) assert.ok(pattern.test(id), id);
  for (const p of fw.DNS_PROVIDERS) assert.ok(pattern.test("dns-" + p.id), p.id);
  assert.ok(!pattern.test("killswitch-refresh"));
  assert.equal(fw.fwDone("dns-adguard"), "Lookups now go only to AdGuard, encrypted.");
  assert.equal(fw.fwDone("killswitch-off"), "The kill switch is off.");
  assert.equal(fw.fwDone("nope"), "");
  const note = "Work is on: turn it off and on again to apply this.";
  assert.equal(
    fw.fwOutcome({ output: { ok: true, message: "x", notes: [note] } }, "killswitch-off").message,
    "The kill switch is off. " + note,
  );
  assert.equal(fw.fwOutcome({ output: { ok: true, message: "x" } }, "killswitch-off").message, "The kill switch is off.");
  const bad = fw.fwOutcome({ output: { ok: false, error: "This step failed: x (why)" } }, "vpn-protect");
  assert.deepEqual(plain(bad), { message: "This step failed: x (why)", failed: true });
});

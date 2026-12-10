.pragma library
.import "logic.js" as Logic

// The Firewall tab's plain-text helpers: `oyst-cli firewall overview --json` parsed into what the cards show, the
// rule form, and the values each firewall command takes. The argument patterns themselves live in logic.js
// (PATTERNS, FW_*), beside every other command's.

var FW_NAMES = { ufw: "UFW", firewalld: "firewalld" };
var FW_BACKENDS = ["ufw", "firewalld"];
var FW_POLICIES = ["allow", "deny", "reject"];
var FW_POLICY_LABELS = { allow: "Allow", deny: "Block", reject: "Refuse" };
var FW_DIRECTIONS = [
    { id: "incoming", label: "Incoming connections", help: "From other computers to this one. Block is the safe choice; your rules below make the exceptions." },
    { id: "outgoing", label: "Outgoing connections", help: "From this computer's apps to the internet and your network." },
    { id: "routed", label: "Forwarded connections", help: "Passing through this computer to another one, as for virtual machines and containers." }
];
var FW_ACTIONS = ["allow", "deny", "limit"];
var FW_ACTION_LABELS = { allow: "Allow", deny: "Block", limit: "Limit", reject: "Refuse" };
var FW_PROTOS = ["tcp", "udp"];
var FW_PROTO_LABELS = { tcp: "TCP", udp: "UDP" };

function _word(v, max) {
    return String(v === undefined || v === null ? "" : v).replace(/[\x00-\x1f\x7f]/g, "").slice(0, max || 64);
}

/// "22/tcp", "1714–1764/udp", "any protocol" for a rule with neither.
function fwPortText(port, proto) {
    var p = _word(port, 24).replace(":", "–");
    var pr = _word(proto, 8);
    if (p === "" || p === "any")
        return pr === "" || pr === "any" ? "Everything" : pr.toUpperCase();
    return pr === "" || pr === "any" ? p + " (TCP and UDP)" : p + "/" + pr;
}

/// One rule row of `firewall overview` as the Rules card shows it.
function fwRule(r, i) {
    var action = _word(r.action, 8);
    var outbound = r.direction === "out";
    var source = _word(r.source, 48) || "anywhere";
    var bits = [outbound ? "Outgoing" : "Incoming", source === "anywhere" ? "from anywhere" : "from " + source];
    if (r.ipv6_only === true)
        bits.push("IPv6 only");
    return {
        key: "fw-rule:" + i,
        action: action,
        port: _word(r.port, 24),
        proto: _word(r.proto, 8),
        source: source,
        outbound: outbound,
        title: (FW_ACTION_LABELS[action] || action) + " " + fwPortText(r.port, r.proto),
        detail: bits.join(" · "),
        removable: r.removable === true,
        editable: r.editable === true
    };
}

function fwZone(z) {
    var list = function (v) {
        return Array.isArray(v) ? v.slice(0, Logic.MAX_ROWS).map(function (x) { return _word(x, 64); }) : [];
    };
    var name = _word(z.name, 64);
    var tags = [];
    if (z["default"] === true)
        tags.push("default");
    if (z.active === true)
        tags.push("in use");
    return {
        name: name,
        label: tags.length ? name + " (" + tags.join(", ") + ")" : name,
        isDefault: z["default"] === true,
        active: z.active === true,
        interfaces: list(z.interfaces),
        sources: list(z.sources),
        services: list(z.services),
        ports: list(z.ports)
    };
}

/// `oyst-cli firewall overview --json`: {ok, problem, backend, on, conflict, ..., rules, zones, statusText}.
function parseFirewall(result) {
    var env = Logic.envelope(result);
    var o = env.output;
    if (!env.ok || !Logic.isObject(o) || typeof o.backend !== "string")
        return { ok: false, problem: env.ok ? "oysterAV printed no firewall state." : env.error, rules: [], zones: [] };
    var backend = FW_NAMES[o.backend] ? o.backend : "none";
    var installed = Logic.isObject(o.installed) ? o.installed : {};
    var defaults = Logic.isObject(o.defaults) ? o.defaults : {};
    var on = o.on === true;
    var name = FW_NAMES[backend] || "";
    var version = _word(o.version, 16);
    var status;
    if (o.conflict === true)
        status = "UFW and firewalld are both running";
    else if (backend === "none")
        status = o.active === "nft-direct" ? "Rules set up by hand (nftables)" : "Not installed";
    else
        status = (on ? "On" : "Off") + " · " + name + (on && version !== "" ? " " + version : "");
    return {
        ok: true,
        problem: "",
        backend: backend,
        name: name,
        on: on,
        conflict: o.conflict === true,
        handMade: o.active === "nft-direct",
        installed: { ufw: installed.ufw === true, firewalld: installed.firewalld === true },
        bothInstalled: installed.ufw === true && installed.firewalld === true,
        sshInUse: o.ssh_in_use === true,
        defaults: {
            incoming: FW_POLICIES.indexOf(defaults.incoming) >= 0 ? defaults.incoming : "",
            outgoing: FW_POLICIES.indexOf(defaults.outgoing) >= 0 ? defaults.outgoing : "",
            routed: FW_POLICIES.indexOf(defaults.routed) >= 0 ? defaults.routed : ""
        },
        rulesReadable: o.rules_readable !== false,
        rules: Array.isArray(o.rules) ? o.rules.slice(0, Logic.MAX_ROWS).filter(Logic.isObject).map(fwRule) : [],
        zones: Array.isArray(o.zones) ? o.zones.slice(0, 64).filter(Logic.isObject).map(fwZone) : [],
        checks: fwButtons(Array.isArray(o.checks) ? o.checks.slice(0, 40).filter(Logic.isObject).map(fwCheck) : []),
        blocked: fwBlocked(o.blocked),
        statusText: status
    };
}

var FW_CHECK_STATES = { ok: "Good", warn: "Weak", info: "Note", unknown: "Can't tell" };
/// The buttons a check may offer: `hardening set ACTION` (the page's harden-set command).
var FW_FIXES = {
    "fw-defaults": "Use safe defaults",
    "ssh-limit": "Limit SSH",
    "dns-quad9": "Use private DNS",
    "dns-adguard": "Use private DNS",
    "dns-cloudflare": "Use private DNS",
    "dns-network": "Use the network's DNS",
    "webrtc-on": "Stop browser IP leaks",
    "webrtc-off": "Remove the browser policy",
    "vpn-protect": "Protect my VPNs",
    "vpn-unprotect": "Undo VPN protection",
    "killswitch-on": "Turn the kill switch on",
    "killswitch-off": "Turn the kill switch off",
    "netid-on": "Hide this computer",
    "netid-off": "Undo network privacy",
    "announce-off": "Stop announcing",
    "announce-on": "Announce again",
    "browser-dns-on": "Use private DNS in browsers",
    "browser-dns-off": "Let browsers choose DNS",
    "browser-privacy-on": "Block browser tracking",
    "browser-privacy-off": "Remove the privacy policy"
};
/// What each fix says once it worked (the page's outcome line).
var FW_DONE = {
    "fw-defaults": "The firewall now uses the safe defaults.",
    "ssh-limit": "SSH is now rate-limited.",
    "dns-network": "Lookups go to your network's DNS again.",
    "webrtc-on": "Browsers now keep your addresses to themselves. Restart them to apply it.",
    "webrtc-off": "The browser policy is removed. Restart browsers to apply it.",
    "vpn-protect": "Your VPNs now keep DNS inside, and their routes are checked first.",
    "vpn-unprotect": "Your VPNs are back to NetworkManager's defaults.",
    "killswitch-on": "The kill switch is on: only VPN traffic leaves this computer.",
    "killswitch-off": "The kill switch is off.",
    "netid-on": "Networks now learn less about this computer, from each network's next connection.",
    "netid-off": "NetworkManager's own defaults are back, from each network's next connection.",
    "announce-off": "This computer no longer announces itself on the network.",
    "announce-on": "This computer announces itself on the network again.",
    "browser-dns-on": "Browsers now use this computer's DNS. Restart them to apply it.",
    "browser-dns-off": "Browsers choose their own DNS again. Restart them to apply it.",
    "browser-privacy-on": "Browser telemetry is off and trackers are blocked. Restart browsers.",
    "browser-privacy-off": "oysterAV's browser privacy policy is removed. Restart browsers."
};
/// Private DNS providers the chooser offers (`hardening set dns-ID`).
var DNS_PROVIDERS = [
    { id: "quad9", label: "Quad9 (blocks malware)" },
    { id: "adguard", label: "AdGuard (blocks ads and trackers)" },
    { id: "cloudflare", label: "Cloudflare (no blocking)" }
];

function fwDone(action) {
    if (FW_DONE[action])
        return FW_DONE[action];
    var p = DNS_PROVIDERS.filter(function (d) { return "dns-" + d.id === action; })[0];
    return p ? "Lookups now go only to " + p.label.split(" (")[0] + ", encrypted." : "";
}

/// What a finished fix says: the page's words, then oysterAV's notes (a VPN that is on takes the change
/// at its next connection). A failure names the step that failed.
function fwOutcome(result, action) {
    var out = Logic.outcome(result, fwDone(action));
    var notes = result && result.output && Array.isArray(result.output.notes) ? result.output.notes : [];
    if (out && !out.failed && notes.length > 0)
        out.message = Logic.clip([out.message].concat(notes.slice(0, 8).map(String)).join(" "));
    return out;
}

/// Each fix gets one button, on the last row that offers it (the leak rows come before the kill
/// switch and VPN profile rows that the fix is about); `chooser` marks the DNS row.
function fwButtons(checks) {
    var last = {};
    checks.forEach(function (c, i) { last[c.action] = i; });
    return checks.map(function (c, i) {
        c.button = c.action !== "" && last[c.action] === i;
        c.chooser = c.button && c.action.indexOf("dns-") === 0 && c.action !== "dns-network";
        return c;
    });
}

/// One check-up row; `fix` is the advice, `action` a button only for the fixes the page knows.
function fwCheck(c) {
    var state = FW_CHECK_STATES[c.state] ? c.state : "unknown";
    var action = FW_FIXES[c.action] ? c.action : "";
    return {
        id: _word(c.id, 40),
        group: Logic.clip(c.group || ""),
        title: Logic.clip(c.title || ""),
        state: state,
        text: FW_CHECK_STATES[state],
        detail: Logic.clip(c.detail || ""),
        fix: Logic.clip(c.fix || ""),
        action: action,
        actionLabel: action ? FW_FIXES[action] : ""
    };
}

/// The distinct fixes the check-up offers, in a stable order (one button each).
function fwFixes(checks) {
    return Object.keys(FW_FIXES).filter(function (id) {
        return checks.some(function (c) { return c.action === id; });
    });
}

/// Last day's blocked connections: one line of text, and the busiest ports.
function fwBlocked(b) {
    if (!Logic.isObject(b) || b.readable === false)
        return { readable: false, count: 0, text: "Can't read the system log as you. Members of the wheel group can.", ports: "" };
    var count = Number(b.count) || 0;
    var ports = (Array.isArray(b.top_ports) ? b.top_ports : []).filter(Logic.isObject).slice(0, 5).map(function (p) {
        return _word(p.port, 20) + " (" + (Number(p.count) || 0) + ")";
    }).join(", ");
    var text = count === 0 ? "Nothing blocked in the last 24 hours." : Logic.plural(count, "connection", "connections") + " blocked in the last 24 hours.";
    return { readable: true, count: count, text: text, ports: ports };
}

/// A blank rule form, or one filled from `rule` (to change it).
function fwForm(rule) {
    if (!rule)
        return { action: "allow", port: "", proto: "tcp", source: "" };
    return { action: rule.action, port: rule.port, proto: rule.proto === "udp" ? "udp" : "tcp", source: rule.source === "anywhere" ? "" : rule.source };
}

/// The four values oyst-cli takes for a rule: action, port, protocol, source ("anywhere" when blank).
function fwRuleArgs(form) {
    var source = String(form.source || "").trim();
    return [form.action, String(form.port || "").trim(), form.proto, source === "" || source.toLowerCase() === "anywhere" ? "anywhere" : source];
}

/// A sentence for a rule form oyst-cli would refuse ("" when it looks fine; oysterAV checks the rest).
function fwFormProblem(form) {
    var a = fwRuleArgs(form);
    if (a[1] === "")
        return "Type a port, like 8080, or a range like 1714:1764.";
    if (!new RegExp(Logic.FW_PORT).test(a[1]))
        return "A port is a number from 1 to 65535, or a range like 1714:1764.";
    var parts = a[1].split(":").map(Number);
    if (parts.some(function (n) { return n < 1 || n > 65535; }) || (parts.length === 2 && parts[0] >= parts[1]))
        return "A port is a number from 1 to 65535, or a range from low to high.";
    if (!new RegExp(Logic.FW_SOURCE).test(a[3]))
        return "From is blank for anywhere, or an address like 192.168.1.20 or a network like 192.168.1.0/24.";
    return "";
}

/// The values for opening a port in a firewalld zone: "8080/tcp".
function fwPortSpec(port, proto) {
    return String(port || "").trim() + "/" + proto;
}

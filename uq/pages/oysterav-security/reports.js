.pragma library
.import "logic.js" as Logic
.import "uq-page.js" as UqPage

// What oysterAV reports about the past and the machine: scan history, the quarantine, the
// schedule, its services, the system check (scanners, helper, audit) and preferences. No Qt
// calls, so Node can test it (tests/uq/logic.test.mjs). Shared helpers and the command
// patterns are in logic.js.

var MAX_ROWS = Logic.MAX_ROWS;
var PROFILE_LABELS = Logic.PROFILE_LABELS;
var FREQUENCIES = Logic.FREQUENCIES;
var WEEKDAYS = Logic.WEEKDAYS;
var SCHEDULE_PROFILES = Logic.SCHEDULE_PROFILES;
var QUARANTINE_MODES = Logic.QUARANTINE_MODES;
var SERVICES = Logic.SERVICES;
var clip = Logic.clip;
var isObject = Logic.isObject;
var plural = Logic.plural;
var envelope = Logic.envelope;
var stamp = Logic.stamp;
var findings = Logic.findings;

// ---- History ----------------------------------------------------------------------------------------------

function parseHistory(result) {
    var env = envelope(result);
    if (!env.ok || !Array.isArray(env.output))
        return { ok: false, problem: env.ok ? "oysterAV printed no history." : env.error, rows: [] };
    var rows = env.output.slice(0, MAX_ROWS).filter(isObject).map(function (r) {
        var n = Number(r.open_findings_count !== undefined ? r.open_findings_count : r.findings_count) || 0;
        var t = r.open_threats_count !== undefined ? Number(r.open_threats_count) || 0 : n;
        var paths = Array.isArray(r.paths) ? r.paths.map(clip).join(", ") : "";
        var label = PROFILE_LABELS[r.profile] || clip(r.profile || "Scan");
        return {
            id: clip(r.job_id || ""),
            when: stamp(r.started_at),
            title: label,
            detail: paths,
            outcome: t > 0 ? plural(t, "threat", "threats") + " found" : (n > 0 ? n + " to check" : (r.state === "cancelled" ? "Cancelled" : (r.clean === false ? "Finished with errors" : "Clean"))),
            threat: t > 0,
            check: t === 0 && n > 0,
            problem: n === 0 && (r.clean === false || r.state === "failed")
        };
    });
    return { ok: true, problem: "", rows: rows };
}

// ---- Quarantine --------------------------------------------------------------------------------------------

function baseName(path) {
    var parts = String(path).split("/");
    return parts[parts.length - 1] || String(path);
}

/// "Encrypted · deleted for good on 2027-03-03": how an entry is kept and for how long.
function keptText(e) {
    var system = String(e.vault_path || "").indexOf("/var/lib/oysterav/") === 0;
    var how = e.sealed === false ? "Unchanged copy from an older oysterAV" : (system ? "Encrypted in the system vault" : "Encrypted, cannot run");
    var until = /^\d{4}-\d{2}-\d{2}/.test(String(e.expires_at || "")) ? String(e.expires_at).slice(0, 10) : "";
    return how + (until ? " · deleted for good on " + until : " · kept until you delete it");
}

/// The line above the list while files flagged by a withdrawn rule are in quarantine.
function withdrawnText(count) {
    if (count < 1)
        return "";
    return count === 1
        ? "1 file was flagged by a rule its publisher has since withdrawn. It is very likely a false alarm."
        : count + " files were flagged by a rule its publisher has since withdrawn. They are very likely false alarms.";
}

/// The note after "Restore them": how many went back, or why some stayed.
function withdrawnNote(result) {
    var env = envelope(result);
    if (env.cancelled)
        return null;
    if (!env.ok)
        return { message: env.error, failed: true };
    var n = isObject(env.output) ? Math.floor(Number(env.output.restored) || 0) : 0;
    return { message: "Restored " + n + (n === 1 ? " file to where it was." : " files to where they were."), failed: false };
}

function parseQuarantine(result) {
    var env = envelope(result);
    if (!env.ok || !Array.isArray(env.output))
        return { ok: false, problem: env.ok ? "oysterAV printed no list." : env.error, rows: [], withdrawn: 0, withdrawnText: "" };
    var rows = env.output.slice(0, MAX_ROWS).filter(isObject).map(function (e) {
        return {
            id: String(Math.floor(Number(e.id) || 0)),
            name: clip(baseName(e.original_path || "")),
            path: clip(e.original_path || ""),
            threat: clip(e.threat_name || "unknown threat"),
            when: stamp(e.quarantined_at),
            kept: keptText(e),
            withdrawn: e.rule_withdrawn === true
        };
    }).filter(function (r) { return r.id !== "0"; });
    var withdrawn = rows.filter(function (r) { return r.withdrawn; }).length;
    return { ok: true, problem: "", rows: rows, withdrawn: withdrawn, withdrawnText: withdrawnText(withdrawn) };
}

/// What a scan found without the finding `ref` ("checks": every Check, "threats": every threat), once it has been dealt with.
function withoutFinding(outcome, ref) {
    var left = !outcome ? [] : outcome.threats.filter(function (f) { return ref === "checks" ? f.grade !== "Check" : (ref === "threats" ? !(f.isThreat && f.canQuarantine) : f.ref !== ref); });
    return !outcome ? null : { message: left.length > 0 ? Logic.verdict(left) : "Everything found is dealt with.", failed: false, threatCount: left.filter(function (f) { return f.isThreat; }).length, threats: left };
}

function approvedRows(list) {
    return (Array.isArray(list) ? list : []).slice(0, MAX_ROWS).filter(isObject).map(function (a) {
        return { ref: clip(a.ref || ""), title: clip(String(a.title || "").replace(/^Warning:\s*/, "").replace(/:$/, "")), path: a.path === "system" ? "" : clip(a.path || ""), when: stamp(a.approved_at) };
    });
}

/// `quarantine verify --json`: a line saying whether the vault is consistent.
function parseVerify(result) {
    // `verify` prints {ok: false, ...} when the vault is not consistent: that is its answer, not a refusal.
    var out = result && isObject(result.output) ? result.output : null;
    if (out === null || !Array.isArray(out.invalid_entries)) {
        var env = envelope(result);
        return { ok: false, problem: env.ok ? "No answer." : env.error, orphans: 0, invalid: 0, clean: false, text: "", approved: [] };
    }
    var o = Number(out.orphan_count) || 0;
    var bad = out.invalid_entries.length;
    var text = o === 0 && bad === 0 ? "The vault is consistent." : (bad > 0 ? plural(bad, "entry", "entries") + (bad === 1 ? " no longer matches its file. " : " no longer match their files. ") : "") + (o > 0 ? plural(o, "stray file", "stray files") + (o === 1 ? " belongs to no entry." : " belong to no entry.") : "");
    return { ok: true, problem: "", orphans: o, invalid: bad, clean: o === 0 && bad === 0, text: text.trim(), approved: approvedRows(out.approved) };
}

// ---- Schedule -----------------------------------------------------------------------------------------------

function parseSchedule(result) {
    var env = envelope(result);
    if (!env.ok || !isObject(env.output) || !isObject(env.output.config))
        return { ok: false, problem: env.ok ? "oysterAV printed no schedule." : env.error };
    var d = env.output;
    var c = d.config;
    var linger = isObject(d.linger) ? d.linger : {};
    return {
        ok: true,
        problem: "",
        enabled: d.enabled === true,
        installed: d.installed === true,
        frequency: FREQUENCIES.indexOf(c.frequency) >= 0 ? c.frequency : "custom",
        time: clip(c.time || "02:00"),
        weekday: WEEKDAYS.indexOf(c.weekday) >= 0 ? c.weekday : "mon",
        profile: SCHEDULE_PROFILES.indexOf(c.profile) >= 0 ? c.profile : "quick",
        quarantine: QUARANTINE_MODES.indexOf(c.quarantine) >= 0 ? c.quarantine : "auto",
        next: clip(d.next || ""),
        lingerOff: linger.available === true && linger.linger === false,
        calendarError: clip(d.calendar_error || "")
    };
}

function scheduleLine(s) {
    if (!s.ok)
        return "";
    if (!s.enabled)
        return "Scheduled scans are off.";
    return s.next !== "" ? "Next scan: " + s.next + "." : "Scheduled scans are on.";
}

/// What `schedule run --json` said: it exits 1 when the scan found threats, with the scan inside.
function scheduleRunOutcome(result) {
    var env = envelope(result);
    if (env.cancelled)
        return null;
    var out = result && isObject(result.output) ? result.output : null;
    if (out && isObject(out.scan)) {
        var open = findings(out.scan).filter(Logic.isOpen);
        var threats = open.filter(function (f) { return f.isThreat; }).length;
        return { message: "The scan finished. " + Logic.verdict(open) + (open.length > 0 ? " See Scans." : ""), failed: threats > 0 };
    }
    return env.ok ? { message: "The scan finished.", failed: false } : { message: env.error, failed: true };
}

// ---- Services -----------------------------------------------------------------------------------------------

/// `services status --json` as one row per service, in SERVICES order.
// What the guard put right and who changed protection, newest first: "2026-12-03 01:02 · ...".
function serviceEvents(details) {
    if (!isObject(details) || !Array.isArray(details.events))
        return [];
    return details.events.slice(0, 5).filter(isObject).map(function (e) {
        return clip(String(e.at || "").slice(0, 16).replace("T", " ") + " · " + String(e.message || ""));
    });
}

function parseServices(result) {
    var env = envelope(result);
    if (!env.ok || !isObject(env.output) || !isObject(env.output.services))
        return { ok: false, problem: env.ok ? "oysterAV printed no services." : env.error, rows: [] };
    var table = env.output.services;
    var rows = SERVICES.filter(function (s) { return isObject(table[s.name]); }).map(function (s) {
        var d = table[s.name];
        var installed = !(isObject(d.details) && d.details.installed === false);
        return {
            name: s.name,
            icon: s.icon || "",
            label: s.label,
            help: s.help,
            running: d.running === true,
            enabled: d.enabled === true,
            installed: installed,
            events: serviceEvents(d.details),
            text: !installed ? "Not installed" : (isObject(d.details) && typeof d.details.note === "string" ? clip(d.details.note) : (d.running === true ? "Running" : "Off") + (d.enabled === true ? ", starts at boot" : ""))
        };
    });
    return { ok: true, problem: "", rows: rows };
}

// ---- System: scanners, helper, audit ---------------------------------------------------------------------

function parseDoctor(result) {
    var env = envelope(result);
    if (!Array.isArray(env.output))
        return { ok: false, problem: env.ok ? "oysterAV printed no scanner list." : env.error, rows: [] };
    var rows = env.output.slice(0, MAX_ROWS).filter(isObject).map(function (p) {
        var installed = p.installed === true;
        var tier = p.tier === "required" ? "Needed" : (p.tier === "recommended" ? "Recommended" : "Optional");
        var version = installed && p.version ? clip(p.version) : "";
        return {
            name: clip(p.name || ""),
            tier: tier,
            installed: installed,
            ok: installed && p.version_ok !== false,
            text: installed ? (p.version_ok === false ? "Too old" + (version ? " (" + version + ")" : "") : "Installed" + (version ? " " + version : "")) : "Missing",
            hint: !installed ? clip(p.install_hint || "") : ""
        };
    });
    return { ok: true, problem: "", rows: rows };
}

function parseHelper(result) {
    var env = envelope(result);
    if (!env.ok || !isObject(env.output))
        return { ok: false, problem: env.ok ? "No answer." : env.error, installed: false, current: false, text: "" };
    var d = env.output;
    var installed = d.installed === true;
    var current = d.policy_current === true;
    var text = !installed ? "oysterAV's helper isn't installed, so rootkit checks and service changes can't ask for your password." : (current ? "The helper is installed and up to date." : "The helper is installed but out of date. Reinstall it from oysterAV.");
    return { ok: true, problem: "", installed: installed, current: current, text: text };
}

function parseAudit(result) {
    var env = envelope(result);
    if (!env.ok || !Array.isArray(env.output))
        return { ok: false, problem: env.ok ? "oysterAV printed no audit log." : env.error, rows: [] };
    var rows = env.output.slice(0, MAX_ROWS).filter(isObject).map(function (r) {
        return { when: stamp(r.ts), title: clip((r.kind || "") + ": " + (r.action || "")), failed: r.success === false || r.success === 0 };
    });
    return { ok: true, problem: "", rows: rows };
}

var UPDATE_STATES = ["ok", "info", "warn", "unknown"];
var HARDENING_STATES = { ok: "On", warn: "Weak", info: "Off", unknown: "Can't tell" };

/// `oyst-cli status hardening --json`: one row per check (title, state word, why, how to fix).
function parseHardening(result) {
    var env = envelope(result);
    if (!env.ok || !isObject(env.output) || !Array.isArray(env.output.checks))
        return { ok: false, problem: env.ok ? "oysterAV printed no hardening checks." : env.error, rows: [], summary: "" };
    var rows = env.output.checks.slice(0, MAX_ROWS).filter(isObject).map(function (c) {
        var state = HARDENING_STATES[c.state] ? c.state : "unknown";
        return { title: clip(c.title || ""), group: clip(c.group || ""), state: state, text: HARDENING_STATES[state], detail: clip(c.detail || ""), fix: clip(c.fix || "") };
    });
    var counts = isObject(env.output.counts) ? env.output.counts : {};
    var weak = Number(counts.warn) || 0;
    var summary = (Number(counts.ok) || 0) + " of " + rows.length + " checks pass" + (weak > 0 ? ", " + plural(weak, "needs", "need") + " attention" : "") + ".";
    var fixes = Array.isArray(env.output.sysctl_fixes) ? env.output.sysctl_fixes.length : 0;
    return { ok: true, problem: "", rows: rows, summary: summary, canHarden: fixes > 0, canUndo: env.output.hardened_by_oysterav === true };
}

/// `oyst-cli status updates --json`: the summary, then one row per known issue and per waiting
/// security-sensitive update. `supported` is false where there is no pacman.
function parseUpdates(result) {
    var env = envelope(result);
    if (!env.ok || !isObject(env.output) || typeof env.output.summary !== "string")
        return { ok: false, problem: env.ok ? "oysterAV printed no update check." : env.error, rows: [], summary: "", state: "unknown", supported: true };
    var out = env.output;
    var state = UPDATE_STATES.indexOf(out.state) >= 0 ? out.state : "unknown";
    var rows = [];
    (Array.isArray(out.known_issues) ? out.known_issues : []).filter(isObject).forEach(function (i) {
        var cves = Array.isArray(i.issues) ? i.issues.slice(0, 4).join(", ") : "";
        rows.push({ title: clip(i.package || ""), state: "warn", text: "Known issue", detail: clip("Installed " + (i.installed || "?") + ", fixed in " + (i.fixed || "?") + (cves ? " (" + cves + ")" : "") + ".") });
    });
    (Array.isArray(out.sensitive) ? out.sensitive : []).filter(isObject).forEach(function (u) {
        rows.push({ title: clip(u.name || ""), state: state === "warn" ? "warn" : "info", text: clip(u.group || ""), detail: clip((u.old || "?") + " → " + (u.new || "?")) });
    });
    var note = out.source === "pacman" ? "Install pacman-contrib for a list that is checked against the servers each time." : "";
    return { ok: true, problem: "", supported: out.supported !== false, state: state, summary: clip(out.summary), rows: rows.slice(0, MAX_ROWS), note: note };
}

// ---- Preferences --------------------------------------------------------------------------------------------------

/// `config show --json`: the preference groups, each with its rows (key, label, kind, choices, value).
function parseConfig(result) {
    var env = envelope(result);
    if (!env.ok || !isObject(env.output) || !Array.isArray(env.output.schema) || !isObject(env.output.values))
        return { ok: false, problem: env.ok ? "oysterAV printed no preferences." : env.error, groups: [], byKey: ({}) };
    var values = env.output.values;
    var order = [];
    var groups = {};
    var byKey = {};
    env.output.schema.slice(0, 100).filter(isObject).forEach(function (s) {
        if (typeof s.key !== "string" || values[s.key] === undefined)
            return;
        var row = {
            key: s.key,
            group: clip(s.group || "Other"),
            label: clip(s.label || s.key),
            help: clip(s.help || ""),
            kind: ["bool", "choice", "int", "text", "list"].indexOf(s.kind) >= 0 ? s.kind : "text",
            choices: Array.isArray(s.choices) ? s.choices.map(String) : [],
            min: typeof s.min === "number" ? s.min : undefined,
            value: values[s.key],
            // Undefined before oysterAV 0.28: such a row is never marked as changed.
            standard: isObject(env.output.defaults) ? env.output.defaults[s.key] : undefined
        };
        byKey[row.key] = row;
        if (!groups[row.group]) {
            groups[row.group] = [];
            order.push(row.group);
        }
        groups[row.group].push(row);
    });
    return { ok: true, problem: "", path: clip(env.output.path || ""), groups: order.map(function (g) { return { title: g, rows: groups[g] }; }), byKey: byKey };
}

/// The preferences that aren't at their default, {key: the default in words}: Settings marks them.
function changedPrefs(prefs) {
    var rows = prefs && prefs.ok ? prefs.byKey : {};
    return UqPage.changedSettings(Object.keys(rows).filter(function (key) {
        return rows[key].standard !== undefined && Logic.PREFS_AS_SERVICES.indexOf(key) < 0;
    }).map(function (key) {
        var def = rows[key];
        return { id: key, value: def.value, "default": def.standard, words: standardWords(def) };
    }));
}

/// A preference's default as its row would show it.
function standardWords(def) {
    if (def.kind === "bool")
        return def.standard ? "On" : "Off";
    if (def.kind === "choice")
        return choiceLabels(def)[def.choices.indexOf(String(def.standard))] || String(def.standard);
    return prefText({ kind: def.kind, value: def.standard }) || "Empty";
}

var GROUP_ICONS = { Scanning: "system-search", Quarantine: "security-medium", Protection: "security-high", Updates: "system-software-update", "System scans": "utilities-system-monitor", "Security news": "news-subscribe", App: "preferences-system" };

function groupIcon(title) {
    return GROUP_ICONS[title] || "configure";
}

// What a choice reads as, by key: the values themselves are oysterAV's config words.
var CHOICE_LABELS = {
    "scan.profile": PROFILE_LABELS,
    "scan.backend": { auto: "Automatic", clamd: "oysterAV's engine (clamd)", clamscan: "clamscan" },
    "scan.clamav_profile": { full: "Every file", "linux-only": "Linux files only" },
    "scan.apply_limits_to": { quick: "Quick scans", all: "Every scan" },
    "runtime.mode": { full: "oysterAV's own copies", lite: "Your distribution's packages" },
    "ui.theme": { uq: "uQ (follows the theme)", system: "System" }
};

/// The words a choice row shows for each of its values (an unknown value reads with a capital).
function choiceLabels(row) {
    var known = CHOICE_LABELS[row && row.key] || {};
    // A plain loop: in QML the choices can arrive as a list Array.isArray doesn't recognise.
    var out = [];
    var choices = row && row.choices ? row.choices : [];
    for (var i = 0; i < (choices.length || 0); ++i) {
        var c = String(choices[i]);
        var words = c.replace(/-/g, " ");
        out.push(known[c] || words.charAt(0).toUpperCase() + words.slice(1));
    }
    return out;
}

/// The text a row shows for its value: a list is comma-separated, a choice is its text.
function prefText(row) {
    if (!row || row.value === null || row.value === undefined)
        return "";
    if (Array.isArray(row.value))
        return row.value.join(", ");
    return String(row.value);
}

/// The value `config set` takes for what the person typed or chose; "" for an empty list.
function prefValue(row, text) {
    if (row.kind === "bool")
        return text === true || text === "true" ? "true" : "false";
    if (row.kind === "list")
        return String(text).split(",").map(function (p) { return p.trim(); }).filter(function (p) { return p !== ""; }).join(",");
    return String(text).trim();
}

/// A sentence for a number the field wouldn't take, "" when it is fine (oysterAV checks the rest).
function prefProblem(row, text) {
    if (row.kind !== "int")
        return "";
    var t = String(text).trim();
    if (!/^[0-9]{1,9}$/.test(t))
        return row.label + " must be a whole number.";
    if (typeof row.min === "number" && Number(t) < row.min)
        return row.label + " must be at least " + row.min + ".";
    return "";
}

// ---- Threat check-up ----------------------------------------------------------------------------------------------

var CHECK_STATES = { warn: "Look at this", info: "Note" };
var CHECK_GROUPS = { virus: "Virus scan", startup: "Starts on its own", processes: "Running now", rootkit: "Rootkit check", packages: "AUR packages", integrity: "System files", browser: "Browser extensions", permissions: "File permissions", apps: "Flatpak apps", services: "Services open to the network" };
var CHECK_ACTION = /^(startup-off|perm-fix|flatpak-tight)-[0-9a-f]{12}$/;
var CHECK_UNDO = /^(perm-undo|flatpak-undo)-[0-9a-f]{12}$/;
var CHECK_ID = /^[0-9a-f]{12}$/;

/// `oyst-cli check run --json`: only what needs a look (the rest is counted), each warn start-up item
/// of yours with a Switch off action, and the items oysterAV switched off (Put back).
function parseCheckup(result) {
    var env = envelope(result);
    if (!env.ok || !isObject(env.output) || !Array.isArray(env.output.rows))
        return { ok: false, problem: env.ok ? "oysterAV printed no check-up." : env.error, rows: [], off: [], summary: "" };
    var out = env.output;
    var rows = out.rows.slice(0, MAX_ROWS).filter(isObject).map(function (r) {
        var state = CHECK_STATES[r.state] ? r.state : "info";
        var action = typeof r.action === "string" && CHECK_ACTION.test(r.action) ? r.action : "";
        return { title: clip(r.title || ""), group: CHECK_GROUPS[r.group] || clip(r.group || ""), state: state, text: CHECK_STATES[state], detail: clip(r.detail || ""), action: action };
    });
    var off = (Array.isArray(out.switched_off) ? out.switched_off : []).filter(function (o) {
        return isObject(o) && typeof o.id === "string" && CHECK_ID.test(o.id);
    }).slice(0, MAX_ROWS).map(function (o) {
        return { title: clip(o.name || o.id), detail: clip(o.source || ""), action: "startup-on-" + o.id };
    }).concat((Array.isArray(out.undo) ? out.undo : []).filter(function (u) {
        return isObject(u) && typeof u.action === "string" && CHECK_UNDO.test(u.action);
    }).slice(0, MAX_ROWS).map(function (u) {
        return { title: clip(u.title || ""), detail: clip(u.detail || ""), action: u.action };
    }));
    var counts = isObject(out.counts) ? out.counts : {};
    var warn = Number(counts.warn) || 0;
    var looked = plural(Number(out.startup_total) || 0, "start-up item", "start-up items") + ", " + plural(Number(out.process_total) || 0, "running program", "running programs") + ", " + plural(Number(out.packages_total) || 0, "AUR package", "AUR packages") + " and " + plural(Number(out.extensions_total) || 0, "browser extension", "browser extensions") + " checked";
    var summary = warn > 0 ? looked + ": " + plural(warn, "needs", "need") + " a look." : looked + ": nothing looks like malware.";
    return { ok: true, problem: "", rows: rows, off: off, summary: summary, warn: warn };
}

.pragma library
.import "uq-page.js" as UqPage
// What the Security page knows that isn't layout: reading what `oyst-cli` prints, wording what
// it says, and checking what the page may send. No Qt calls, so Node can test it
// (tests/uq/logic.test.mjs). Text from scanners (file names, threat names) is only ever shown as
// plain text and cut to length.

var MAX_ROWS = 200;
var MAX_TEXT = 300;
var WORKING = "Working…";
var APP_ID = "io.github.asafelobotomy.OysterAV.desktop";

var PROFILES = ["quick", "full"];
var PROFILE_LABELS = { quick: "Quick (ClamAV)", full: "Full (ClamAV and maldet)", integrity: "Rootkit check", suite: "Everything" };
var FREQUENCIES = ["hourly", "daily", "weekly"];
var FREQUENCY_LABELS = { hourly: "Every hour", daily: "Every day", weekly: "Every week" };
var WEEKDAYS = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"];
var WEEKDAY_LABELS = { mon: "Monday", tue: "Tuesday", wed: "Wednesday", thu: "Thursday", fri: "Friday", sat: "Saturday", sun: "Sunday" };
var SCHEDULE_PROFILES = ["quick", "full", "integrity", "suite"];
var QUARANTINE_MODES = ["auto", "on", "off"];
// Preferences shown on the Protection tab, beside on-access scanning, instead of under Preferences.
// clamonacc.enabled and maldet_monitor.enabled are the Protection switches themselves, so they show nowhere else.
var ON_ACCESS_KEYS = ["clamonacc.prevention", "clamonacc.paths", "clamonacc.exclude_paths"];
// Switched by their service on the Protection tab, so they have no preference row.
var PREFS_AS_SERVICES = ["clamonacc.enabled", "maldet_monitor.enabled"];
var PREFS_ELSEWHERE = PREFS_AS_SERVICES.concat(ON_ACCESS_KEYS);
var QUARANTINE_LABELS = { auto: "As in preferences", on: "Always", off: "Never" };

// What each service is for, in the order the Protection tab lists them.
var SERVICES = [
    { name: "protection", icon: "security-high", label: "Tamper protection", help: "Keeps the scanners on, locks the protection settings and guards the quarantine. Turning it off asks for an administrator's password and is recorded." },
    { name: "clamd", icon: "system-search", label: "Background virus scanner", help: "Keeps the virus definitions loaded, so scans start at once." },
    { name: "clamonacc", icon: "document-open", label: "On-access scanning", help: "Scans a file when it is opened, in the folders set below." },
    { name: "freshclam-timer", icon: "system-software-update", label: "Signature updates", help: "Fetches new virus signatures in the background." },
    { name: "maldet-monitor", icon: "document-new", label: "Linux Malware Detect monitor", help: "Watches for new files with maldet." },
    { name: "fail2ban", icon: "dialog-password", label: "Fail2ban", help: "Blocks addresses that keep failing to log in." },
    { name: "schedule-linger", icon: "system-log-out", label: "Scans while logged out", help: "Lets scheduled scans run when you aren't signed in." }
];

// The patterns of page.toml, so a bad value is refused here with a sentence instead of by uQ with a
// code. tests/uq/logic.test.mjs checks they are the same.
var FOLDER = "^/[^\\x00-\\x1f\\x7f]*$";
var ENTRY = "^[1-9][0-9]{0,8}$";
var ENTRY_OR_WITHDRAWN = "^([1-9][0-9]{0,8}|withdrawn)$"; // restore: one entry, or every withdrawn-rule file
var ENTRY_OR_ALL = "^([1-9][0-9]{0,8}|all)$"; // delete: one entry, or "all" (Delete all)
var FINDING_ACTION = "^(approve|repair|quarantine|unapprove|undo|delete)$";
var FINDING = "^([0-9a-f]{12}|checks|threats)$"; // one finding, or every Check or threat
var SERVICE = "^(clamd|clamonacc|freshclam-timer|fail2ban|maldet-monitor|schedule-linger|protection)$";
// The firewall's values (oyst-cli firewall ...). A port is one number or a range "1714:1764"; a source is
// "anywhere" or an address or network.
var FW_STATE = "^(on|off)$";
var FW_APPS = "^(on|off|mode-(watch|block)|essentials|app-(allow|block):/[^\\x00-\\x1f\\x7f]{1,300}|rule-(on|off|delete):[A-Za-z0-9][A-Za-z0-9 ._+@:()-]{0,119})$";
var FW_BACKEND = "^(ufw|firewalld)$";
var FW_DIRECTION = "^(incoming|outgoing|routed)$";
var FW_POLICY = "^(allow|deny|reject)$";
var FW_ACTION = "^(allow|deny|limit)$";
var FW_PORT = "^[0-9]{1,5}(:[0-9]{1,5})?$";
var FW_PROTO = "^(tcp|udp)$";
var FW_SOURCE = "^(anywhere|[0-9A-Fa-f.:]{2,39}(/[0-9]{1,3})?)$";
var FW_OP = "^(add|remove)$";
var FW_ZONE = "^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$";
var FW_PORT_SPEC = "^[0-9]{1,5}/(tcp|udp)$";
var FW_RULE = [FW_ACTION, FW_PORT, FW_PROTO, FW_SOURCE];
var PATTERNS = {
    "scan-folder": ["^(quick|full)$", FOLDER],
    "preview-scan": ["^(quick|full)$", FOLDER],
    "finding-do": [FINDING_ACTION, FINDING],
    "preview-finding": [FINDING_ACTION, FINDING],
    "quarantine-restore": [ENTRY_OR_WITHDRAWN],
    "quarantine-delete": [ENTRY_OR_ALL],
    "quarantine-purge": [ENTRY_OR_ALL],
    "preview-restore": [ENTRY_OR_WITHDRAWN],
    "preview-delete": [ENTRY_OR_ALL],
    "harden-set": ["^(apply|revert|fw-defaults|ssh-limit|dns-(quad9|adguard|cloudflare|network)|webrtc-(on|off)|vpn-(protect|unprotect)|killswitch-(on|off)|netid-(on|off)|announce-(off|on)|browser-(dns|privacy)-(on|off)|startup-(off|on)-[0-9a-f]{12}|(perm-fix|perm-undo|flatpak-tight|flatpak-undo)-[0-9a-f]{12})$"],
    "preview-harden": ["^(apply|revert|fw-defaults|ssh-limit|dns-(quad9|adguard|cloudflare|network)|webrtc-(on|off)|vpn-(protect|unprotect)|killswitch-(on|off)|netid-(on|off)|announce-(off|on)|browser-(dns|privacy)-(on|off)|startup-(off|on)-[0-9a-f]{12}|(perm-fix|perm-undo|flatpak-tight|flatpak-undo)-[0-9a-f]{12})$"],
    "service-set": [SERVICE, "^(on|off)$"],
    "preview-service": [SERVICE, "^(on|off)$"],
    "schedule-change": ["^(frequency|time|weekday|profile|quarantine)$", "^(hourly|daily|weekly|([01][0-9]|2[0-3]):[0-5][0-9]|mon|tue|wed|thu|fri|sat|sun|quick|full|integrity|suite|auto|on|off)$"],
    "fw-apps": [FW_APPS],
    "preview-fw-apps": [FW_APPS],
    "fw-turn": [FW_STATE],
    "preview-fw-turn": [FW_STATE],
    "fw-use": [FW_BACKEND],
    "preview-fw-use": [FW_BACKEND],
    "fw-policy": [FW_DIRECTION, FW_POLICY],
    "preview-fw-policy": [FW_DIRECTION, FW_POLICY],
    "fw-rule-add": FW_RULE,
    "preview-fw-rule-add": FW_RULE,
    "fw-rule-remove": FW_RULE,
    "preview-fw-rule-remove": FW_RULE,
    "fw-rule-change": FW_RULE.concat(FW_RULE),
    "preview-fw-rule-change": FW_RULE.concat(FW_RULE),
    "fw-zone-port": [FW_OP, FW_ZONE, FW_PORT_SPEC],
    "preview-fw-zone-port": [FW_OP, FW_ZONE, FW_PORT_SPEC],
    "fw-zone-service": [FW_OP, FW_ZONE, FW_ZONE],
    "preview-fw-zone-service": [FW_OP, FW_ZONE, FW_ZONE],
    "config-set": ["^(scan|clamav|quarantine|clamonacc|maldet_monitor|runtime|fangfrisch|rkhunter|lynis|ui|firewall)\\.[a-z_]{1,40}$", "^[^\\x00-\\x1f\\x7f]{0,600}$"]
};

function clip(value) {
    return UqPage.clip(value, MAX_TEXT);
}

function isObject(v) {
    return UqPage.isObject(v);
}

function plural(n, one, many) {
    return UqPage.plural(n, one, many);
}

function isCancelled(result) {
    return UqPage.isCancelled(result);
}

/// Why `args` can't be sent to `command` ("" when they can), by the patterns of page.toml.
function argsProblem(command, args) {
    var patterns = PATTERNS[command];
    if (!patterns)
        return args.length === 0 ? "" : "That doesn't take arguments.";
    if (args.length !== patterns.length)
        return "That needs " + patterns.length + " value(s).";
    for (var i = 0; i < patterns.length; ++i) {
        var text = String(args[i]);
        if (text.charAt(0) === "-" || text.indexOf("\0") >= 0 || !new RegExp(patterns[i]).test(text))
            return "That value isn't allowed here.";
    }
    return "";
}

/// What a command answered, whatever its exit code: {ok, cancelled, error, output}. oyst-cli prints
/// {ok: false, error} for a refusal, so its words are kept; `scan` exits 1 with a full result when it
/// finds threats, which is not a failure of the command.
function envelope(result) {
    if (!isObject(result))
        return { ok: false, cancelled: false, error: "No answer.", output: null };
    if (result.cancelled === true)
        return { ok: false, cancelled: true, error: "Cancelled", output: null };
    var out = result.output === undefined ? null : result.output;
    if (isObject(out) && out.ok === false)
        return { ok: false, cancelled: false, error: clip(out.error || out.message || result.error || "oysterAV refused."), output: out };
    if (result.error)
        return { ok: false, cancelled: false, error: clip(result.error), output: out };
    return { ok: true, cancelled: false, error: "", output: out };
}

function outcome(result, doing) {
    var env = envelope(result);
    if (env.cancelled)
        return null;
    if (env.ok)
        return { message: doing || "Done.", failed: false };
    return { message: env.error, failed: true };
}

function withNote(notes, key, note) {
    return UqPage.withNote(notes, key, note);
}

// ---- Dates and sizes ---------------------------------------------------------------------------

function two(n) {
    return n < 10 ? "0" + n : String(n);
}

/// "2026-11-16 14:41" from an ISO time, "never" when there is none.
function stamp(iso) {
    if (!iso)
        return "never";
    var text = String(iso).replace("T", " ");
    return text.slice(0, 16);
}

function ageText(hours) {
    if (hours === null || hours === undefined || isNaN(Number(hours)))
        return "unknown";
    var h = Number(hours);
    if (h < 1)
        return "less than an hour old";
    if (h < 48)
        return plural(Math.round(h), "hour", "hours") + " old";
    return plural(Math.round(h / 24), "day", "days") + " old";
}

function bytesText(n) {
    if (typeof n !== "number" || n < 0)
        return "";
    var units = ["B", "KB", "MB", "GB", "TB"];
    var v = n;
    var i = 0;
    while (v >= 1000 && i < units.length - 1) {
        v /= 1000;
        i++;
    }
    return (i === 0 || v >= 10 ? Math.round(v) : Math.round(v * 10) / 10) + " " + units[i];
}

// ---- Status --------------------------------------------------------------------------------------

/// `status summary --json`: {ok, problem, state: ok|warning|threat, title, reasons, scanning, lastScan, sigText, sigStale, quarantined, open}.
// The summary's own checks (`checks` in `status summary --deep`), by id, as the Overview names them.
var CHECK_LABELS = { firewall: "Firewall", protection: "Tamper protection", boot_guard: "Boot files" };

function parseSummary(result) {
    var env = envelope(result);
    if (!env.ok || !isObject(env.output))
        return { ok: false, problem: env.ok ? "oysterAV printed no status." : env.error, state: "", title: "Status unavailable", reasons: [], scanning: false, lastScan: "never", sigText: "", sigStale: false, quarantined: 0, open: 0, toHandle: [], removed: [], checks: [], setupDone: true };
    var d = env.output;
    var state = d.state === "ok" || d.state === "threat" ? d.state : "warning";
    var reasons = Array.isArray(d.reasons) ? d.reasons.slice(0, 20).map(clip) : [];
    return {
        ok: true,
        problem: "",
        state: state,
        title: state === "ok" ? "Protected" : (state === "threat" ? "Threat found" : "Needs attention"),
        reasons: reasons,
        scanning: d.scanning === true,
        lastScan: stamp(d.last_scan_at),
        sigText: d.signature_age_hours === null || d.signature_age_hours === undefined ? "missing" : ageText(d.signature_age_hours),
        sigStale: d.signatures_stale === true,
        quarantined: Number(d.quarantine_count) || 0,
        open: Number(d.open_findings) || 0,
        toHandle: findings({ findings: d.to_handle }),
        removed: Array.isArray(d.removed) ? d.removed.slice(0, 20).filter(isObject) : [],
        checks: Array.isArray(d.checks) ? d.checks.slice(0, 10).filter(isObject).map(function (c) {
            return { id: clip(c.id || ""), label: CHECK_LABELS[c.id] || clip(c.id || ""), state: c.state === "ok" ? "ok" : "warn", detail: clip(c.detail || "") };
        }) : [],
        // Only an explicit false gates the page: an older oyst-cli that doesn't say is taken as set up.
        setupDone: d.setup_completed !== false
    };
}

/// `setup status --json`: {ok, problem, completed, needsAttention, lines}; lines say what is still open, in plain words.
function parseSetup(result) {
    var env = envelope(result);
    if (!env.ok || !isObject(env.output))
        return { ok: false, problem: env.ok ? "oysterAV printed no setup state." : env.error, completed: false, needsAttention: true, lines: [] };
    var d = env.output;
    var lines = [];
    var req = Array.isArray(d.missing_required) ? d.missing_required.slice(0, 20).map(clip) : [];
    if (req.length > 0)
        lines.push("Scanners to install: " + req.join(", "));
    if (d.missing_signatures === true)
        lines.push("Virus signatures aren't downloaded yet.");
    if (d.helper_missing === true)
        lines.push("oysterAV's password helper isn't installed or is out of date.");
    if (d.install_mismatch === true)
        lines.push("Setup was run for a different install of oysterAV.");
    if (d.completed !== true)
        lines.unshift("First-time setup hasn't been run.");
    return { ok: true, problem: "", completed: d.completed === true, needsAttention: d.needs_attention !== false, lines: lines };
}

/// What a finished setup run says: steps that failed are named, since oysterAV leaves setup open then.
function setupOutcome(result) {
    var env = envelope(result);
    if (env.cancelled)
        return null;
    var out = isObject(env.output) ? env.output : {};
    if (!env.ok && !Array.isArray(out.steps))
        return { message: env.error, failed: true };
    var steps = Array.isArray(out.steps) ? out.steps : [];
    var bad = steps.filter(function (s) { return isObject(s) && s.ok === false && s.skipped !== true; }).slice(0, 6).map(function (s) { return clip(s.step || "a step") + (s.message ? " (" + clip(s.message) + ")" : ""); });
    if (out.completed === true)
        return { message: "Setup is complete.", failed: false };
    return { message: bad.length > 0 ? "Setup isn't finished: " + bad.join("; ") + "." : "Setup isn't finished.", failed: true };
}

function summaryLine(s) {
    if (!s.ok)
        return "";
    return "Last scan " + s.lastScan + ". Signatures: " + s.sigText + ". " + plural(s.quarantined, "file", "files") + " in quarantine.";
}

/// `job status --json`: a scan running now, from anywhere (oysterAV, the timer, this page).
function parseJob(result) {
    var env = envelope(result);
    var d = env.ok && isObject(env.output) ? env.output : {};
    return {
        active: d.active === true,
        percent: Math.max(0, Math.min(100, Number(d.percent) || 0)),
        pack: clip(d.pack || ""),
        message: clip(d.message || ""),
        jobId: clip(d.job_id || "")
    };
}

// ---- Scans: streamed progress ----------------------------------------------------------------------

/// The state of a scan the page started; `kind` is "scan" or "rootkit".
function startScan(kind, label) {
    return { kind: kind, label: label, percent: -1, stage: "Starting", done: false, result: null };
}

/// Fold one line of the scan's output into the state: {event: progress, stage, percent} or {event: result, ...}.
function reduceScan(state, ev) {
    if (!isObject(ev))
        return state;
    var next = Object.assign({}, state);
    if (ev.event === "progress") {
        next.percent = typeof ev.percent === "number" ? Math.max(0, Math.min(100, ev.percent)) : state.percent;
        next.stage = ev.stage ? clip(ev.stage) : state.stage;
    } else if (ev.event === "result") {
        next.result = ev;
        next.percent = 100;
        next.done = true;
    }
    return next;
}

/// 0..1, or -1 when the scan hasn't said how far it is (an indeterminate bar).
function fraction(state) {
    if (!state || state.percent < 0 || (state.percent === 0 && !state.done))
        return -1;
    return state.percent / 100;
}

function scanLine(state) {
    if (!state)
        return "";
    if (state.done)
        return "Finished.";
    var pct = state.percent > 0 ? " " + Math.round(state.percent) + "%" : "";
    return state.stage === "Starting" ? "Starting " + state.label + "…" : state.label + ": " + state.stage + pct;
}

// How a finding is graded (oyst_core/finding_grade.py): only Threat turns the verdict red.
var GRADES = { critical: "Threat", high: "Threat", medium: "Suspicious", low: "Check", info: "Note" };
var MALWARE = ["clamav", "maldet"];

function findings(result) {
    var list = result && Array.isArray(result.findings) ? result.findings : [];
    return list.slice(0, MAX_ROWS).filter(isObject).map(function (f) {
        var malware = MALWARE.indexOf(f.pack) >= 0;
        var sev = GRADES[f.severity] ? f.severity : (malware ? "high" : "medium");
        var movable = f.can_quarantine === true;
        // A malware hit is named by its signature; a system check by what it saw, without "Warning:".
        var said = String(f.message || "").replace(/^Warning:\s*/, "").replace(/:$/, "");
        var title = malware || said === "" ? (f.threat_name || "unknown") : said;
        return { pack: clip(f.pack || ""), path: clip(f.path || ""), threat: clip(f.threat_name || "unknown"), title: clip(title), quarantined: f.quarantined === true, resolved: f.resolved === true, severity: sev, grade: GRADES[sev], isThreat: GRADES[sev] === "Threat", note: clip(f.note || ""), canQuarantine: movable, canRepair: !!f.repair_package, ref: clip(f.ref || "") };
    });
}

/// Still needs someone: not quarantined, not resolved, and more than a note.
function isOpen(f) {
    return !f.quarantined && !f.resolved && f.severity !== "info";
}

/// "2 threats found. 3 more to check." / "No threats found. 3 things to check."
function verdict(open) {
    var threats = open.filter(function (f) { return f.isThreat; }).length;
    var checks = open.length - threats;
    if (threats > 0)
        return plural(threats, "threat", "threats") + " found." + (checks > 0 ? " " + checks + " more to check." : "");
    return "No threats found." + (checks > 0 ? " " + plural(checks, "thing", "things") + " to check." : "");
}

/// What a finished scan says: {message, failed, threatCount, threats: [{path, threat, ...}]}. `done` is
/// the stream's own result (code, error); the scan's JSON is what tells clean from infected. `threats`
/// holds every open finding, threats first, each with its grade and note.
function scanOutcome(state, done) {
    var env = envelope(done);
    if (env.cancelled)
        return null;
    var result = state && state.result;
    if (!result) {
        var code = done && typeof done.code === "number" ? done.code : 0;
        var why = code === 3 ? "Another scan is already running." : (env.error || "The scan ended without a result.");
        return { message: why, failed: true, threatCount: 0, threats: [] };
    }
    var open = findings(result).filter(isOpen).sort(function (a, b) { return (b.isThreat ? 1 : 0) - (a.isThreat ? 1 : 0); });
    var errs = Array.isArray(result.pack_errors) ? result.pack_errors.map(function (e) { return clip((e.pack || "scanner") + ": " + (e.error || "failed")); }) : [];
    if (result.state === "cancelled")
        return { message: "The scan was cancelled.", failed: false, threatCount: 0, threats: [] };
    var text = verdict(open);
    if (errs.length > 0)
        text += " " + errs.slice(0, 3).join("; ") + (errs.length > 3 ? "; …" : "") + ".";
    var threatCount = open.filter(function (f) { return f.isThreat; }).length;
    return { message: text, failed: errs.length > 0 && open.length === 0, threatCount: threatCount, threats: open };
}

function scanArgs(profile, folder) {
    return [profile, folder];
}

function folderPath(url) {
    var s = String(url);
    return s.indexOf("file://") === 0 ? decodeURIComponent(s.slice(7)) : "";
}

// ---- Plans (the `--dry-run --json` document) ---------------------------------------------------------

/// A line for under a folder choice: "1,204 files, 1 scanner(s)" or why the scan would be refused.
function planLine(result) {
    var env = envelope(result);
    if (!env.ok || !isObject(env.output))
        return env.ok ? "" : env.error;
    var d = env.output;
    if (d.would_refuse === true)
        return clip(d.reason || "oysterAV would refuse this.");
    return clip(d.summary || "");
}

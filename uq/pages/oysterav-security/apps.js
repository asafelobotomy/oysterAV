.pragma library
.import "logic.js" as Logic

// "Apps going online": `firewall apps overview` (OpenSnitch, the per-app firewall) turned into what the
// card shows. Every string from oysterAV is clipped; nothing here runs a command.

var STATES = { ok: "ok", risk: "warn", blocked: "warn", unknown: "muted" };
var READ_WORDS = {
    "ui-open": "OpenSnitch's own window is open, so its rules show there. Close it to see them here.",
    "no-grpc": "Install python-grpcio to see OpenSnitch's rules here.",
    "no-answer": "OpenSnitch didn't answer. It may be starting; try Refresh in a moment.",
    "network-ui": "OpenSnitch is set up to talk to a window on another computer, so oysterAV leaves it alone.",
    "socket-taken": "Something else holds OpenSnitch's window socket, so oysterAV can't read its rules."
};

function _text(value, max) {
    return typeof value === "string" ? Logic.clip(value).slice(0, max || 200) : "";
}

function _base(path) {
    var text = _text(path, 300);
    var cut = text.lastIndexOf("/");
    return cut >= 0 ? text.slice(cut + 1) : text;
}

function _list(value) {
    return Array.isArray(value) ? value.slice(0, 200) : [];
}

function _ago(row) {
    var ns = Number(row.unixnano) || 0;
    if (ns <= 0)
        return _text(row.time, 30);
    var mins = Math.max(0, Math.round((Date.now() - ns / 1e6) / 60000));
    if (mins < 1)
        return "just now";
    if (mins < 60)
        return mins + " min ago";
    if (mins < 60 * 24)
        return Math.round(mins / 60) + " h ago";
    return Math.round(mins / 1440) + " d ago";
}

function parseApps(result) {
    var env = Logic.envelope(result);
    var o = env.output;
    if (!env.ok || !Logic.isObject(o) || typeof o.installed !== "boolean")
        return { ok: false, problem: env.ok ? "oysterAV printed nothing about OpenSnitch." : env.error };
    var read = Logic.isObject(o.read) ? o.read : {};
    var mode = ["off", "watch", "block"].indexOf(o.mode) >= 0 ? o.mode : "off";
    var version = _text(o.version, 16);
    var status = !o.installed ? "Not installed"
        : (o.active ? "On" + (version !== "" ? " · OpenSnitch " + version : "") : "Off");
    var blocked = _list(o.blocked).map(function (row) {
        var count = Number(row.count) || 1;
        var where = _text(row.to, 120) + (row.port ? ":" + row.port : "");
        return {
            app: _text(row.app, 300),
            name: _text(row.name, 60) || _base(row.app) || "Unknown app",
            detail: [where, count > 1 ? count + " tries" : "", _ago(row)].filter(function (w) { return w !== ""; }).join(" · "),
            allowable: typeof row.app === "string" && row.app.charAt(0) === "/"
        };
    });
    var rules = _list(o.rules).map(function (r) {
        var name = _text(r.name, 120);
        return {
            name: name,
            title: _text(r.label, 80) || name,
            action: r.action === "block" ? "Block" : "Allow",
            detail: (r.ours ? "oysterAV's rule · " : "") + (_text(r.about, 160) || _text(r.target, 160)) + (r.temporary ? " · until restart" : ""),
            enabled: r.enabled === true,
            ours: r.ours === true
        };
    });
    var essentials = _list(o.essentials).map(function (e) {
        return {
            id: _text(e.id, 20),
            label: _text(e.label, 60),
            why: _text(e.why, 120),
            words: _text(e.words, 160),
            state: STATES[e.state] || "muted",
            installed: e.installed === true
        };
    });
    return {
        ok: true,
        problem: "",
        installed: o.installed === true,
        active: o.active === true,
        enabled: o.enabled === true,
        mode: mode,
        status: status,
        readOk: read.ok === true,
        readProblem: read.ok === true || !o.active ? "" : (READ_WORDS[read.code] || _text(read.message, 300)),
        warnings: _list(o.warnings).map(function (w) { return _text(w, 300); }),
        blocked: blocked,
        rules: rules,
        essentials: essentials,
        essentialsOk: essentials.every(function (e) { return e.state === "ok"; })
    };
}

function appsOutcome(result, doing) {
    return Logic.outcome(result, doing);
}

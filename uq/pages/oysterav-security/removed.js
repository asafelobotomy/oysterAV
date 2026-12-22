.pragma library
.import "logic.js" as Logic

// Threats oysterAV removed by itself (the summary's "removed"), as rows for RemovedList.qml.

/// [{ref, title, threat, path, detail}], newest first as oysterAV sends them.
function rows(list) {
    return (Array.isArray(list) ? list : []).filter(Logic.isObject).map(function (r) {
        var path = Logic.clip(r.path || "");
        var by = r.source === "real-time protection" ? "real-time protection" : "a " + Logic.clip(r.source || "scan");
        return {
            ref: /^[0-9a-f]{12}$/.test(String(r.id)) ? String(r.id) : "",
            title: path.split("/").pop() || "Unknown file",
            threat: Logic.clip(r.threat || "unknown"),
            path: path,
            detail: "Found by " + by + " on " + Logic.stamp(r.at) + "." + (Number(r.stopped) > 0 ? " The program running from it was closed." : "")
        };
    }).filter(function (r) { return r.ref !== ""; });
}

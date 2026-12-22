// The Overview tab, the banners and the states a read can be in.
import QtQuick
import QtTest

PageHarness {
    id: root

    TestCase {
        id: tc
        name: "Overview"
        when: windowShown

        function init() {
            root.reset();
        }

        function test_shows_the_threat_and_why() {
            const page = root.pageLoader.item;
            tryVerify(() => root.shown("Threat found") !== null);
            verify(root.showing("• 1 threat found in the last scan") !== null);
            verify(root.shown("2026-11-16 09:30") !== null, "the last scan, at a glance");
            compare(root.named("signatures-age").text, "missing");
            verify(root.shown("1 file") !== null);
            verify(root.shown("Firewall") !== null && root.showing("ufw is on") !== null, "the summary's own checks");
            compare(page.summary.state, "threat");
            // the first reads of an opened page: status, the job, and the followed config only
            compare(root.runs("summary").length, 1);
            compare(root.runs("job").length, 1);
            verify(root.fakeCtx.calls.some(c => c[0] === "watch" && c[1] === "config"));
            compare(root.runs("quarantine-list").length, 0, "tabs that aren't open aren't read");
            compare(root.runs("doctor").length, 0);
        }

        function test_what_the_last_scan_left_is_dealt_with_here() {
            const ref = root.pageLoader.item.summary.toHandle[0].ref;
            tryVerify(() => root.named("approve-" + ref) !== null);
            verify(root.shown("Threat · Win.Test.EICAR_HDB-1") !== null);
            root.fakeCtx.commands.summary = root.protectedSummary();
            root.fakeCtx.commands["finding-do"] = root.ok({ ok: true, handled: 1, message: "Approved." });
            root.press(root.named("approve-" + ref));
            tryVerify(() => root.named("approve-" + ref) === null);
            compare(root.runs("finding-do")[0][2], ["approve", ref]);
            verify(root.shown("Approved.") !== null, "and says so");
        }

        function test_what_oysterav_removed_can_be_put_back_or_deleted() {
            const summary = root.protectedSummary();
            summary.output.removed = [{ id: "0a1b2c3d4e5f", at: "2026-12-22T00:35:57", path: "/home/me/Downloads/invoice.exe", threat: "Win.Trojan.X-1", source: "real-time protection", entry: 4, stopped: 1 }];
            root.fakeCtx.commands.summary = summary;
            root.open();
            tryVerify(() => root.named("undo-0a1b2c3d4e5f") !== null);
            verify(root.shown("invoice.exe · Win.Trojan.X-1") !== null);
            verify(root.showing("The program running from it was closed.") !== null);
            root.fakeCtx.commands["finding-do"] = root.ok({ ok: true, message: "Deleted for good." });
            root.fakeCtx.commands.summary = root.protectedSummary();
            root.press(root.named("delete-0a1b2c3d4e5f"));
            tryVerify(() => root.named("delete-0a1b2c3d4e5f") === null);
            compare(root.runs("finding-do")[0][2], ["delete", "0a1b2c3d4e5f"]);
        }

        function test_a_protected_computer() {
            root.fakeCtx.commands.summary = root.protectedSummary();
            root.open();
            tryVerify(() => root.shown("Protected") !== null);
            compare(root.showing("• "), null, "no reasons to list");
            compare(root.named("signatures-age").text, "5 hours old");
        }

        function test_a_failed_read_says_so_and_keeps_the_page() {
            root.fakeCtx.commands.summary = { code: 127, error: "exit code 127: oyst-cli: command not found", output: null };
            root.open();
            tryVerify(() => root.shown("Couldn't read oysterAV's status") !== null);
            verify(root.showing("command not found") !== null);
            verify(root.shown("Status unavailable") !== null);
            verify(root.named("tab-Scans") !== null, "the tabs are still there");
        }

        function test_loading_shows_a_bar_not_a_word() {
            root.open();
            // answers come later (as in Settings): until then the status says nothing, and a bar moves
            const bars = [];
            root.walk(root.pageLoader.item, it => {
                if (it.visible && it.indeterminate === true)
                    bars.push(it);
            });
            verify(bars.length > 0, "an indeterminate bar while the status is read");
            verify(root.shown("Checking…") === null, "no bare Checking…");
            tryVerify(() => root.shown("Threat found") !== null);
            let left = 0;
            root.walk(root.pageLoader.item, it => {
                if (it.visible && it.indeterminate === true)
                    left++;
            });
            compare(left, 0, "the bar is gone once the status is in");
        }

        function test_update_signatures() {
            tryVerify(() => root.named("update-signatures") !== null);
            root.press(root.named("update-signatures"));
            tryVerify(() => root.runs("update-signatures").length === 1);
            tryVerify(() => root.shown("Signatures updated.") !== null);
            tryVerify(() => root.runs("summary").length === 2, 2000, "the status is read again");
        }

        function test_a_failed_signature_update_shows_oysterAVs_words() {
            root.fakeCtx.commands["update-signatures"] = { code: 2, error: "exit code 2", output: { ok: false, message: "freshclam is not installed" } };
            tryVerify(() => root.named("update-signatures") !== null);
            root.press(root.named("update-signatures"));
            tryVerify(() => root.shown("freshclam is not installed") !== null);
        }

        function test_a_scan_running_elsewhere_shows_progress_and_can_be_cancelled() {
            root.fakeCtx.commands.job = root.ok({ active: true, job_id: "j", pack: "clamav", message: "Scanning ~/Downloads", percent: 42, started_at: "2026-11-16T10:00:00", state: "running" });
            root.pageLoader.item.loadJob();
            tryVerify(() => root.shown("A scan is running") !== null);
            verify(root.showing("clamav: Scanning ~/Downloads") !== null);
            root.press(root.named("cancel-job"));
            tryVerify(() => root.runs("scan-cancel").length === 1);
            // the scan ended meanwhile: its result is news
            root.fakeCtx.commands.job = root.ok({ active: false, job_id: null, pack: "", message: "", percent: 0 });
            const before = root.runs("summary").length;
            root.pageLoader.item.loadJob();
            tryVerify(() => root.runs("summary").length > before);
            verify(root.shown("A scan is running") === null);
        }

        function test_open_oysterav() {
            const open = root.shown("Open oysterAV");
            verify(open !== null);
            open.clicked();
            tryVerify(() => root.fakeCtx.calls.some(c => c[0] === "openApp" && c[1] === "io.github.asafelobotomy.OysterAV.desktop"));
        }
    }

    Component.onCompleted: root.tc = tc
}

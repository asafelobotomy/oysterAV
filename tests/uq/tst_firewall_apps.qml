// The Firewall tab's "Apps going online" card (OpenSnitch): status, the block-or-let-out choice, the essentials,
// recently blocked apps with Allow, and the rules with on/off and Remove.
import QtQuick
import QtTest

PageHarness {
    id: root

    TestCase {
        id: tc
        name: "FirewallApps"
        when: windowShown

        function init() {
            root.reset();
        }

        function apps(extra) {
            return root.ok(Object.assign(root.fixture("firewall-apps.json"), extra || {}));
        }

        function openApps() {
            root.tab("Firewall");
            tryVerify(() => root.named("apps-power") !== null);
            tryVerify(() => root.shown("On · OpenSnitch 1.7.2") !== null);
        }

        function test_shows_state_blocked_apps_and_rules() {
            openApps();
            verify(root.named("apps-power").checked);
            compare(root.named("apps-mode").currentIndex, 1, "blocking apps nobody allowed");
            verify(root.shown("python3.13") !== null);
            verify(root.shown("Allow Claude") !== null);
            verify(root.shown("Block every other app") !== null);
            verify(root.shown("Allow firefox") !== null);
            verify(root.shown("Would be blocked: no rule allows it.") !== null);
            verify(root.named("apps-essentials").visible);
        }

        function test_allow_a_blocked_app() {
            openApps();
            root.press(root.named("apps-allow-0"));
            tryVerify(() => root.runs("fw-apps").length === 1);
            compare(root.runs("fw-apps")[0][2], ["app-allow:/usr/bin/python3.13"]);
            tryVerify(() => root.shown("python3.13 can go online now.") !== null);
        }

        function test_mode_rules_and_essentials() {
            openApps();
            root.choose(root.named("apps-mode"), 0);
            tryVerify(() => root.runs("fw-apps").length === 1);
            compare(root.runs("fw-apps")[0][2], ["mode-watch"]);
            tryVerify(() => root.shown("Apps can go online unless a rule blocks them.") !== null);
            tryVerify(() => root.named("apps-rule-on-3").enabled);
            root.flip(root.named("apps-rule-on-3"));
            tryVerify(() => root.runs("fw-apps").length === 2);
            compare(root.runs("fw-apps")[1][2], ["rule-off:my-firefox"]);
            tryVerify(() => root.named("apps-rule-remove-3").enabled);
            root.press(root.named("apps-rule-remove-3"));
            tryVerify(() => root.runs("fw-apps").length === 3);
            compare(root.runs("fw-apps")[2][2], ["rule-delete:my-firefox"]);
            tryVerify(() => root.named("apps-essentials").enabled);
            root.press(root.named("apps-essentials"));
            tryVerify(() => root.runs("fw-apps").length === 4);
            compare(root.runs("fw-apps")[3][2], ["essentials"]);
        }

        function test_off_and_not_installed() {
            root.fakeCtx.commands["firewall-apps"] = apps({ active: false, mode: "off", rules: [], blocked: [] });
            root.tab("Firewall");
            tryVerify(() => root.shown("Off") !== null);
            verify(!root.named("apps-power").checked);
            root.flip(root.named("apps-power"));
            tryVerify(() => root.runs("fw-apps").length === 1);
            compare(root.runs("fw-apps")[0][2], ["on"]);
            root.reset();
            root.fakeCtx.commands["firewall-apps"] = apps({ installed: false, active: false, enabled: false });
            root.tab("Firewall");
            tryVerify(() => root.shown("OpenSnitch isn't installed. Bindle's Security group can add it.") !== null);
        }

        function test_window_open_explains_why_nothing_shows() {
            root.fakeCtx.commands["firewall-apps"] = apps({ read: { ok: false, code: "ui-open", message: "x" }, rules: [] });
            root.tab("Firewall");
            tryVerify(() => root.shown("OpenSnitch's own window is open, so its rules show there. Close it to see them here.") !== null);
            verify(!root.named("apps-mode").enabled);
        }
    }

    Component.onCompleted: root.tc = tc
}

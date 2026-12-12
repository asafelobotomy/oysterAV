// The Firewall tab's "Apps going online" card: OpenSnitch, the per-app firewall. The firewall above decides
// what may come in; this decides which apps may go out. Read with `firewall apps overview` (no password: oysterAV
// briefly stands in for OpenSnitch's window). Every change is `fw-apps CHANGE`: a plan first, then one password
// prompt through oysterAV's helper. There are no pop-ups: a blocked app is listed here, with Allow beside it.
import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.uq.settings
import "apps.js" as Apps

SettingsCard {
    id: card

    property var host
    property var apps: null
    readonly property bool ready: card.apps !== null && card.apps.ok
    readonly property bool live: card.ready && card.apps.active
    readonly property bool usable: card.live && card.apps.readOk && !!card.host && !card.host.busy

    function load() {
        if (!card.host || !card.host.ctx)
            return;
        card.host.ctx.command.run("firewall-apps", [], card.host.guard(r => card.apps = Apps.parseApps(r)));
    }

    function change(key, what, doing) {
        card.host.write(key, "fw-apps", [what], () => card.load(), doing);
    }

    function stateColor(state) {
        if (state === "ok")
            return card.host.successColor();
        return state === "warn" ? card.host.warningColor() : card.host.mutedColor();
    }

    title: "Apps going online"
    iconName: "network-transmit-receive"
    help: "OpenSnitch decides, app by app, which programs may connect out. The firewall above guards what comes in."
    wide: true
    Layout.fillWidth: true
    onVisibleChanged: if (card.visible && card.apps === null) card.load()
    Component.onCompleted: if (card.visible) card.load()
    actions: [
        QQC2.Button {
            text: "Refresh"
            icon.name: "view-refresh"
            onClicked: card.load()
        }
    ]

    Loading {
        loading: card.apps === null
        problem: card.apps !== null && !card.apps.ok ? card.apps.problem : ""
        what: "OpenSnitch"
        Layout.fillWidth: true
    }
    SettingRow {
        settingId: "firewall-apps"
        label: "OpenSnitch"
        iconName: "security-high"
        highlight: card.host ? card.host.highlight : ""
        visible: card.ready
        enabled: card.ready && card.apps.installed && !card.host.busy
        Layout.fillWidth: true

        UqLabel {
            objectName: "apps-status"
            text: card.ready ? card.apps.status : ""
            opacity: 0.7
        }
        QQC2.Switch {
            objectName: "apps-power"
            checked: card.live
            onToggled: {
                const want = checked;
                checked = Qt.binding(() => card.live);
                card.change("apps:power", want ? "on" : "off", want ? "OpenSnitch is on." : "OpenSnitch is off.");
            }
        }
    }
    UqLabel {
        visible: card.ready && !card.apps.installed
        text: "OpenSnitch isn't installed. Bindle's Security group can add it."
        opacity: 0.7
        wrapMode: Text.Wrap
        Layout.fillWidth: true
    }
    Outcome {
        host: card.host
        noteKey: "apps:power"
        Layout.fillWidth: true
    }
    SettingRow {
        label: "Apps you haven't allowed"
        iconName: "dialog-cancel"
        visible: card.live
        enabled: card.usable
        Layout.fillWidth: true

        QQC2.ComboBox {
            objectName: "apps-mode"
            model: ["Let them go online", "Block them"]
            currentIndex: card.ready && card.apps.mode === "block" ? 1 : 0
            Accessible.name: "Apps you haven't allowed"
            onActivated: index => {
                currentIndex = Qt.binding(() => card.ready && card.apps.mode === "block" ? 1 : 0);
                card.change("apps:mode", index === 1 ? "mode-block" : "mode-watch", index === 1 ? "Apps you haven't allowed are blocked now." : "Apps can go online unless a rule blocks them.");
            }
        }
    }
    Outcome {
        host: card.host
        noteKey: "apps:mode"
        bar: true
        Layout.fillWidth: true
    }
    Repeater {
        model: card.ready ? card.apps.warnings.concat(card.apps.readProblem !== "" ? [card.apps.readProblem] : []) : []

        UqLabel {
            required property string modelData

            objectName: "apps-warning"
            text: modelData
            color: card.host.warningColor()
            wrapMode: Text.Wrap
            Layout.fillWidth: true
        }
    }
    AppsLists {
        card: card
        visible: card.live && card.apps.readOk
        Layout.fillWidth: true
    }
}

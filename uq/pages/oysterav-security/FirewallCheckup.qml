// The Firewall tab's check-up: is the firewall set up the safe way, does anything leak around the VPN,
// and what did it block in the last day. Read with the rest of `firewall overview` (no password). The
// buttons are `hardening set fw-defaults|ssh-limit`: a plan first, then one password prompt; oysterAV's
// helper works out the changes again from the firewall itself.
import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.uq.settings
import "firewall.js" as Fw

SettingsCard {
    id: card

    property var owner
    readonly property var host: card.owner ? card.owner.host : null
    readonly property var fw: card.owner && card.owner.ready ? card.owner.fw : null
    readonly property var checks: card.fw ? card.fw.checks : []
    readonly property var fixes: Fw.fwFixes(card.checks)

    function stateColor(state) {
        if (state === "ok")
            return card.host.successColor();
        return state === "warn" ? card.host.warningColor() : card.host.mutedColor();
    }

    function fix(action) {
        card.host.write("fw:checkup", "harden-set", [action], () => card.owner.after(), action === "ssh-limit" ? "SSH is now rate-limited." : "The firewall now uses the safe defaults.");
    }

    title: "Check-up"
    iconName: "security-medium"
    help: "Whether the firewall is set up the safe way for a desktop, and, while a VPN is on, whether anything goes around it."
    visible: card.fw !== null && card.checks.length > 0
    wide: true
    Layout.fillWidth: true
    actions: [
        QQC2.Button {
            objectName: "fw-fix-fw-defaults"
            visible: card.fixes.indexOf("fw-defaults") >= 0
            text: Fw.FW_FIXES["fw-defaults"]
            icon.name: "security-high"
            enabled: !!card.host && !card.host.busy
            onClicked: card.fix("fw-defaults")
        },
        QQC2.Button {
            objectName: "fw-fix-ssh-limit"
            visible: card.fixes.indexOf("ssh-limit") >= 0
            text: Fw.FW_FIXES["ssh-limit"]
            icon.name: "network-server"
            enabled: !!card.host && !card.host.busy
            onClicked: card.fix("ssh-limit")
        }
    ]

    Outcome {
        host: card.host
        noteKey: "fw:checkup"
        bar: true
        Layout.fillWidth: true
    }
    Repeater {
        model: card.checks

        ColumnLayout {
            id: row

            required property var modelData
            required property int index

            spacing: 2
            Layout.fillWidth: true

            UqLabel {
                visible: row.index === 0 || card.checks[row.index - 1].group !== row.modelData.group
                text: row.modelData.group
                font.bold: true
                Layout.topMargin: row.index === 0 ? 0 : 8
            }
            SettingRow {
                settingId: row.index === 0 ? "firewall-checkup" : ""
                label: row.modelData.title
                highlight: card.host ? card.host.highlight : ""
                Layout.fillWidth: true

                UqLabel {
                    objectName: "fw-check-" + row.modelData.id
                    text: row.modelData.text
                    color: card.stateColor(row.modelData.state)
                }
            }
            UqLabel {
                text: row.modelData.detail
                opacity: 0.7
                wrapMode: Text.Wrap
                Layout.fillWidth: true
            }
            UqLabel {
                visible: row.modelData.fix !== "" && row.modelData.state !== "ok"
                text: row.modelData.fix
                opacity: 0.7
                wrapMode: Text.Wrap
                Layout.fillWidth: true
            }
        }
    }
    UqLabel {
        text: "Blocked"
        font.bold: true
        visible: card.fw !== null
        Layout.topMargin: 8
    }
    UqLabel {
        objectName: "fw-blocked"
        visible: card.fw !== null
        text: card.fw ? card.fw.blocked.text + (card.fw.blocked.ports !== "" ? " Most tried: " + card.fw.blocked.ports + "." : "") : ""
        opacity: 0.7
        wrapMode: Text.Wrap
        Layout.fillWidth: true
    }
}

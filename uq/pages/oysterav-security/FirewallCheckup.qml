// The Firewall tab's check-up: is the firewall set up the safe way, does anything leak around the VPN,
// and what did it block in the last day. Read with the rest of `firewall overview` (no password). The
// buttons are `hardening set FIX` (safe defaults, SSH limit, private DNS, browser policy, VPN profiles,
// kill switch), one per fix on the last row that offers it: a plan first, then one password prompt;
// oysterAV's helper works out the changes again as root.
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

    function stateColor(state) {
        if (state === "ok")
            return card.host.successColor();
        return state === "warn" ? card.host.warningColor() : card.host.mutedColor();
    }

    function fix(action) {
        card.host.write("fw:checkup", "harden-set", [action], () => card.owner.after(), result => Fw.fwOutcome(result, action));
    }

    title: "Firewall check-up"
    iconName: "security-medium"
    help: "Whether the firewall is set up the safe way for a desktop, whether lookups and browsers keep your addresses private, and, while a VPN is on, whether anything goes around it."
    visible: card.fw !== null && card.checks.length > 0
    wide: true
    Layout.fillWidth: true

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
                iconName: row.modelData.state === "ok" ? "security-high" : (row.modelData.state === "warn" ? "security-low" : "security-medium")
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
            RowLayout {
                visible: row.modelData.button
                spacing: 8

                UqComboBox {
                    id: provider

                    objectName: "fw-dns-provider"
                    visible: row.modelData.chooser
                    model: Fw.DNS_PROVIDERS
                    textRole: "label"
                    valueRole: "id"
                    Accessible.name: "Private DNS provider"
                }
                QQC2.Button {
                    objectName: "fw-fix-" + row.modelData.action
                    text: row.modelData.actionLabel
                    enabled: !!card.host && !card.host.busy
                    onClicked: card.fix(row.modelData.chooser ? "dns-" + provider.currentValue : row.modelData.action)
                }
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

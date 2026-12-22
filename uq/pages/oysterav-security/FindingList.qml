// Open findings, worst first, each with what it means and what oysterAV can do about it: Repair (put a
// changed system file back from its package), Quarantine (move the file away) or Approve (not a threat).
import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.uq.settings

ColumnLayout {
    id: list

    /// The page (Page.qml): settle() runs an action, after a sheet that shows the plan.
    property var host
    /// Logic.findings() rows.
    property var rows: []
    readonly property int checks: list.rows.filter(f => f.grade === "Check" && f.ref !== "").length
    readonly property int threats: list.rows.filter(f => f.isThreat && f.canQuarantine && f.ref !== "").length
    /// Whether the last action has something to say here.
    readonly property bool said: !!list.host && list.host.noteFor("findings") !== null

    visible: list.rows.length > 0 || list.said
    spacing: 6

    Outcome {
        host: list.host
        noteKey: "findings"
        Layout.fillWidth: true
    }
    QQC2.Button {
        objectName: "quarantine-threats"
        text: "Quarantine all " + list.threats + " threats…"
        icon.name: "security-medium"
        visible: list.threats > 1
        enabled: !!list.host && !list.host.busy
        onClicked: list.host.settle("quarantine", "threats")
    }
    Outcome {
        host: list.host
        noteKey: "f:threats"
        Layout.fillWidth: true
    }
    QQC2.Button {
        objectName: "approve-checks"
        text: "Approve all " + list.checks + " checks…"
        icon.name: "dialog-ok-apply"
        visible: list.checks > 1
        enabled: !!list.host && !list.host.busy
        onClicked: list.host.settle("approve", "checks")
    }
    Outcome {
        host: list.host
        noteKey: "f:checks"
        Layout.fillWidth: true
    }
    Repeater {
        model: list.rows

        ColumnLayout {
            id: row

            required property var modelData

            spacing: 2
            Layout.fillWidth: true

            SettingRow {
                label: row.modelData.grade + " · " + row.modelData.title
                iconName: row.modelData.isThreat ? "security-low" : "dialog-warning"
                Layout.fillWidth: true

                QQC2.Button {
                    objectName: "repair-" + row.modelData.ref
                    text: "Repair…"
                    icon.name: "tools-wizard"
                    visible: row.modelData.canRepair && row.modelData.ref !== ""
                    enabled: !!list.host && !list.host.busy
                    onClicked: list.host.settle("repair", row.modelData.ref)
                }
                QQC2.Button {
                    objectName: "quarantine-" + row.modelData.ref
                    text: "Quarantine…"
                    icon.name: "security-medium"
                    visible: row.modelData.canQuarantine && row.modelData.ref !== ""
                    enabled: !!list.host && !list.host.busy
                    onClicked: list.host.settle("quarantine", row.modelData.ref)
                }
                QQC2.Button {
                    objectName: "approve-" + row.modelData.ref
                    text: "Approve…"
                    icon.name: "dialog-ok-apply"
                    visible: row.modelData.ref !== ""
                    enabled: !!list.host && !list.host.busy
                    onClicked: list.host.settle("approve", row.modelData.ref)
                }
            }
            UqLabel {
                visible: row.modelData.path !== "system" && row.modelData.path !== ""
                text: row.modelData.path
                opacity: 0.7
                elide: Text.ElideMiddle
                Layout.fillWidth: true
            }
            UqLabel {
                visible: row.modelData.note !== ""
                text: row.modelData.note
                opacity: 0.7
                wrapMode: Text.Wrap
                Layout.fillWidth: true
            }
            Outcome {
                host: list.host
                noteKey: "f:" + row.modelData.ref
                bar: true
                Layout.fillWidth: true
            }
        }
    }
}

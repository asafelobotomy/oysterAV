// Threats oysterAV stopped and moved to quarantine by itself, each with a way back (Put back: it was
// safe) and a way to be done with it (Delete: gone for good).
import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.uq.settings

ColumnLayout {
    id: list

    /// The page (Page.qml): settle() runs an action, after a sheet that shows the plan.
    property var host
    /// Removed.rows() rows.
    property var rows: []

    spacing: 6

    Repeater {
        model: list.rows

        ColumnLayout {
            id: row

            required property var modelData

            spacing: 2
            Layout.fillWidth: true

            SettingRow {
                label: row.modelData.title + " · " + row.modelData.threat
                iconName: "security-high"
                Layout.fillWidth: true

                QQC2.Button {
                    objectName: "undo-" + row.modelData.ref
                    text: "Put back…"
                    icon.name: "edit-undo"
                    enabled: !!list.host && !list.host.busy
                    onClicked: list.host.settle("undo", row.modelData.ref)
                }
                QQC2.Button {
                    objectName: "delete-" + row.modelData.ref
                    text: "Delete…"
                    icon.name: "edit-delete"
                    enabled: !!list.host && !list.host.busy
                    onClicked: list.host.settle("delete", row.modelData.ref)
                }
            }
            UqLabel {
                text: row.modelData.path
                opacity: 0.7
                elide: Text.ElideMiddle
                Layout.fillWidth: true
            }
            UqLabel {
                text: row.modelData.detail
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

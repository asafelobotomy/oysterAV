// The System tab's "Threat check-up" card: `oyst-cli check run` reads what starts on its own
// (autostart, services, shell files, cron, preload), programs running from odd places and the
// monthly rootkit check. Only what needs a look is listed. Switch off moves one of your start-up
// items aside (a plan first, no password); Put back restores it.
import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.uq.settings
import "reports.js" as Reports

SettingsCard {
    id: card

    property var host
    property var report: null

    function load() {
        if (!card.host || !card.host.ctx)
            return;
        card.host.ctx.command.run("check", [], card.host.guard(result => {
            card.report = Reports.parseCheckup(result);
        }));
    }

    function fix(action) {
        const done = {
            "startup-off": "Switched off. It's kept, so you can put it back.",
            "startup-on": "Put back. It starts on its own again.",
            "perm-fix": "Tightened. Put back restores the old permissions.",
            "flatpak-tight": "Tightened. Put back gives the app its old access.",
        };
        const kind = action.replace(/-[0-9a-f]{12}$/, "");
        card.host.write("checkup", "harden-set", [action], () => card.load(), done[kind] || "Put back.");
    }

    function stateColor(state) {
        return state === "warn" ? card.host.warningColor() : card.host.mutedColor();
    }

    title: "Threat check-up"
    iconName: "security-medium"
    help: "Looks for malware that hides in what starts with your computer or is running now. Reads a few hundred small files, no password, nothing is changed until you say so."
    wide: true
    Layout.fillWidth: true
    onVisibleChanged: if (card.visible && card.report === null) card.load()
    Component.onCompleted: if (card.visible) card.load()
    actions: [
        QQC2.Button {
            objectName: "checkup-refresh"
            text: "Check again"
            icon.name: "view-refresh"
            enabled: !!card.host && !card.host.busy
            onClicked: card.load()
        }
    ]

    Loading {
        loading: card.report === null
        problem: card.report !== null && !card.report.ok ? card.report.problem : ""
        what: "the check-up"
        Layout.fillWidth: true
    }
    Outcome {
        host: card.host
        noteKey: "checkup"
        Layout.fillWidth: true
    }
    UqLabel {
        objectName: "checkup-summary"
        visible: card.report !== null && card.report.ok
        text: card.report !== null ? card.report.summary : ""
        color: card.report !== null && card.report.warn > 0 ? card.host.warningColor() : card.host.successColor()
        font.bold: true
        wrapMode: Text.Wrap
        Layout.fillWidth: true
    }
    Repeater {
        model: card.report !== null && card.report.ok ? card.report.rows : []

        ColumnLayout {
            id: row

            required property var modelData
            required property int index

            spacing: 2
            Layout.fillWidth: true

            SettingRow {
                settingId: row.index === 0 ? "checkup" : ""
                label: row.modelData.group + " · " + row.modelData.title
                highlight: card.host ? card.host.highlight : ""
                Layout.fillWidth: true

                UqLabel {
                    text: row.modelData.text
                    color: card.stateColor(row.modelData.state)
                }
                QQC2.Button {
                    objectName: "checkup-off-" + row.index
                    visible: row.modelData.action !== ""
                    enabled: !!card.host && !card.host.busy
                    text: row.modelData.action.indexOf("startup-off-") === 0 ? "Switch off" : "Tighten"
                    onClicked: card.fix(row.modelData.action)
                }
            }
            UqLabel {
                text: row.modelData.detail
                opacity: 0.7
                wrapMode: Text.Wrap
                Layout.fillWidth: true
            }
        }
    }
    UqLabel {
        visible: card.report !== null && card.report.ok && card.report.off.length > 0
        text: "Changed by oysterAV"
        font.bold: true
        topPadding: 6
    }
    Repeater {
        model: card.report !== null && card.report.ok ? card.report.off : []

        SettingRow {
            id: offRow

            required property var modelData
            required property int index

            label: offRow.modelData.title
            Layout.fillWidth: true

            QQC2.Button {
                objectName: "checkup-on-" + offRow.index
                enabled: !!card.host && !card.host.busy
                text: "Put back"
                icon.name: "edit-undo"
                onClicked: card.fix(offRow.modelData.action)
            }
        }
    }
}

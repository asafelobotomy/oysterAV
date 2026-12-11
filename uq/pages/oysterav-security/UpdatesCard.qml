// The System tab's "Updates and known issues" card: `oyst-cli status updates` (how many updates
// wait, days since the last full update, the security-sensitive ones, and installed packages
// with a known issue an update fixes). Read-only: updating is bindleUP's or pacman's job.
import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.uq.settings
import "reports.js" as Reports

SettingsCard {
    id: card

    property var host
    property var report: null
    // One read per visit: the card stays visible while it loads, so "no report yet" alone would ask twice.
    property bool asked: false

    function load() {
        if (!card.host || !card.host.ctx)
            return;
        card.asked = true;
        card.report = null;
        card.host.ctx.command.run("updates", [], card.host.guard(result => {
            card.report = Reports.parseUpdates(result);
        }));
    }

    function stateColor(state) {
        if (state === "ok")
            return card.host.successColor();
        return state === "warn" ? card.host.warningColor() : card.host.mutedColor();
    }

    title: "Updates and known issues"
    iconName: "system-software-update"
    help: "Security fixes arrive as ordinary updates, so what matters is what is waiting and for how long. The list is checked against the package servers at most once an hour. Update with bindleUP or your package manager."
    wide: true
    visible: card.report === null || !card.report.ok || card.report.supported
    Layout.fillWidth: true
    onVisibleChanged: if (card.visible && card.report === null && !card.asked) card.load()
    Component.onCompleted: if (card.visible) card.load()
    actions: [
        QQC2.Button {
            text: "Refresh"
            icon.name: "view-refresh"
            enabled: card.report !== null
            onClicked: card.load()
        }
    ]

    Loading {
        loading: card.report === null
        problem: card.report !== null && !card.report.ok ? card.report.problem : ""
        what: "the update check"
        Layout.fillWidth: true
    }
    SettingRow {
        settingId: "updates"
        visible: card.report !== null && card.report.ok
        label: "Status"
        iconName: "system-software-update"
        highlight: card.host ? card.host.highlight : ""
        Layout.fillWidth: true

        UqLabel {
            objectName: "updates-summary"
            text: card.report !== null ? card.report.summary : ""
            color: card.report !== null ? card.stateColor(card.report.state) : card.host.mutedColor()
            font.bold: true
            wrapMode: Text.Wrap
            Layout.fillWidth: true
        }
    }
    Repeater {
        model: card.report !== null && card.report.ok ? card.report.rows : []

        ColumnLayout {
            id: row

            required property var modelData

            spacing: 2
            Layout.fillWidth: true

            SettingRow {
                label: row.modelData.title
                Layout.fillWidth: true

                UqLabel {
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
        }
    }
    UqLabel {
        visible: card.report !== null && card.report.ok && card.report.note !== ""
        text: card.report !== null && card.report.ok ? card.report.note : ""
        opacity: 0.7
        wrapMode: Text.Wrap
        Layout.fillWidth: true
    }
}

// The Overview tab: is this computer protected, how fresh the signatures are, and any scan running now.
import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.uq.settings
import "logic.js" as Logic
import "removed.js" as Removed

SettingsTab {
    id: tab

    /// The page (Page.qml): its state and its changes.
    property var host
    readonly property var summary: tab.host ? tab.host.summary : null

    function stateColor() {
        if (tab.summary === null || !tab.summary.ok)
            return tab.host.mutedColor();
        if (tab.summary.state === "ok")
            return tab.host.successColor();
        return tab.summary.state === "threat" ? tab.host.errorColor() : tab.host.warningColor();
    }

    // A green shield only when oysterAV says everything is fine; unknown looks unknown.
    function stateIcon() {
        if (tab.summary === null || !tab.summary.ok)
            return "dialog-question";
        if (tab.summary.state === "ok")
            return "security-high";
        return tab.summary.state === "threat" ? "security-low" : "security-medium";
    }

    title: "Overview"
    iconName: stateIcon()

    SettingsCard {
        title: "Security status"
        iconName: tab.stateIcon()
        help: "Read from oysterAV's last scan, its signature files and the quarantine. Looking never starts a scan."
        Layout.fillWidth: true
        actions: [
            QQC2.Button {
                text: "Refresh"
                icon.name: "view-refresh"
                onClicked: tab.host.reloadAll()
            }
        ]

        Loading {
            loading: tab.summary === null
            problem: tab.summary !== null && !tab.summary.ok ? tab.summary.problem : ""
            what: "the status"
            Layout.fillWidth: true
        }
        SettingRow {
            settingId: "status"
            label: tab.summary !== null && tab.summary.ok ? tab.summary.title : "Status unavailable"
            iconName: tab.stateIcon()
            highlight: tab.host ? tab.host.highlight : ""
            visible: tab.summary !== null
            Layout.fillWidth: true

            Rectangle {
                objectName: "state-dot"
                width: 14
                height: 14
                radius: 7
                color: tab.stateColor()
            }
        }
        Repeater {
            model: tab.summary !== null && tab.summary.ok ? tab.summary.reasons : []

            UqLabel {
                required property var modelData
                text: "• " + modelData
                wrapMode: Text.Wrap
                Layout.fillWidth: true
            }
        }
        QQC2.Button {
            text: "Scan a folder…"
            icon.name: "system-search"
            onClicked: tab.host.showScans()
        }
    }

    // What is left open, from the last scan or real-time protection, with what can be done about each.
    SettingsCard {
        objectName: "to-handle"
        title: "For you to decide"
        iconName: tab.stateIcon()
        help: "oysterAV removes known malware by itself and settles what installed software explains. For the rest: Repair puts a changed system file back from its package, Quarantine moves a file out of the way, and Approve stops reporting it until it changes. Undo an approval under Quarantine."
        wide: true
        visible: tab.summary !== null && tab.summary.ok && (tab.summary.toHandle.length > 0 || findings.said)
        Layout.fillWidth: true

        FindingList {
            id: findings
            host: tab.host
            rows: tab.summary !== null ? tab.summary.toHandle : []
            Layout.fillWidth: true
        }
    }

    // Threats oysterAV acted on by itself in the last week, until they are dealt with.
    SettingsCard {
        id: removedCard
        readonly property var removed: tab.summary !== null && tab.summary.ok ? Removed.rows(tab.summary.removed) : []
        objectName: "removed"
        title: "Removed by oysterAV"
        iconName: "security-high"
        help: "Known malware is stopped and moved to quarantine at once. It can't run there. Put back returns the file and stops reporting it, Delete removes it for good, and left alone it is deleted after its keep time."
        wide: true
        visible: removedCard.removed.length > 0
        Layout.fillWidth: true

        RemovedList {
            host: tab.host
            rows: removedCard.removed
            Layout.fillWidth: true
        }
    }

    // One line per part of oysterAV's protection, each opening the tab that changes it.
    SettingsCard {
        title: "At a glance"
        iconName: "view-list-details"
        help: "Each row opens the tab where it is changed."
        visible: tab.summary !== null && tab.summary.ok
        Layout.fillWidth: true

        SettingRow {
            label: "Last scan"
            iconName: "system-search"
            Layout.fillWidth: true

            UqLabel {
                text: tab.summary !== null ? tab.summary.lastScan : ""
                opacity: 0.7
            }
            QQC2.Button {
                text: "Scans"
                icon.name: "go-next"
                onClicked: tab.host.showTab("scans")
            }
        }
        SettingRow {
            label: "Virus signatures"
            iconName: "system-software-update"
            Layout.fillWidth: true

            UqLabel {
                objectName: "signatures-age"
                text: tab.summary !== null ? tab.summary.sigText : ""
                color: tab.summary !== null && tab.summary.sigStale ? tab.host.warningColor() : tab.host.mutedColor()
            }
            QQC2.Button {
                objectName: "update-signatures"
                text: "Update"
                icon.name: "view-refresh"
                enabled: !!tab.host && !tab.host.busy
                onClicked: tab.host.write("update", "update-signatures", [], () => tab.host.loadSummary(), "Signatures updated.")
            }
        }
        Outcome {
            host: tab.host
            noteKey: "update"
            bar: true
            Layout.fillWidth: true
        }
        SettingRow {
            label: "Quarantine"
            iconName: "security-medium"
            Layout.fillWidth: true

            UqLabel {
                text: tab.summary !== null ? Logic.plural(tab.summary.quarantined, "file", "files") : ""
                opacity: 0.7
            }
            QQC2.Button {
                text: "Quarantine"
                icon.name: "go-next"
                onClicked: tab.host.showTab("quarantine")
            }
        }
        Repeater {
            model: tab.summary !== null && tab.summary.ok ? tab.summary.checks : []

            SettingRow {
                required property var modelData

                label: modelData.label
                iconName: modelData.state === "ok" ? "security-high" : "security-low"
                Layout.fillWidth: true

                UqLabel {
                    text: modelData.detail
                    color: modelData.state === "ok" ? tab.host.successColor() : tab.host.warningColor()
                    elide: Text.ElideRight
                    Layout.maximumWidth: 260
                }
                QQC2.Button {
                    visible: modelData.id === "firewall" || modelData.id === "protection"
                    text: modelData.id === "firewall" ? "Firewall" : "Protection"
                    icon.name: "go-next"
                    onClicked: tab.host.showTab(modelData.id)
                }
            }
        }
    }

    SettingsCard {
        title: "A scan is running"
        iconName: "system-search"
        help: "Started in oysterAV, by the timer or here. Cancelling stops it between scanners."
        wide: true
        visible: !!tab.host && tab.host.job.active && !tab.host.streaming
        Layout.fillWidth: true

        QQC2.ProgressBar {
            indeterminate: !!tab.host && tab.host.job.percent <= 0
            value: tab.host ? tab.host.job.percent / 100 : 0
            Layout.fillWidth: true
        }
        UqLabel {
            text: tab.host ? (tab.host.job.pack !== "" ? tab.host.job.pack + ": " : "") + tab.host.job.message : ""
            wrapMode: Text.Wrap
            Layout.fillWidth: true
        }
        QQC2.Button {
            objectName: "cancel-job"
            text: "Cancel the scan"
            icon.name: "process-stop"
            enabled: !!tab.host && !tab.host.busy
            onClicked: tab.host.cancelScan()
        }
        Outcome {
            host: tab.host
            noteKey: "cancel"
            Layout.fillWidth: true
        }
    }
}

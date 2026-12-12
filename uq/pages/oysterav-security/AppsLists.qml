// The lists inside "Apps going online": the essentials that must stay online, the apps OpenSnitch blocked
// recently (each with Allow), and every OpenSnitch rule (on/off, Remove). Changes go through the card.
import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.uq.settings

ColumnLayout {
    id: lists

    required property var card
    readonly property var apps: lists.card.apps
    readonly property bool usable: lists.card.usable

    spacing: 6

    RowLayout {
        Layout.topMargin: 8
        Layout.fillWidth: true

        UqLabel {
            text: "Must stay online"
            font.bold: true
            Layout.fillWidth: true
        }
        QQC2.Button {
            objectName: "apps-essentials"
            text: "Allow all of these"
            icon.name: "dialog-ok-apply"
            visible: !!lists.apps && !lists.apps.essentialsOk
            enabled: lists.usable
            onClicked: lists.card.change("apps:essentials", "essentials", "Your essentials are allowed.")
        }
    }
    Outcome {
        host: lists.card.host
        noteKey: "apps:essentials"
        Layout.fillWidth: true
    }
    Repeater {
        model: lists.apps ? lists.apps.essentials : []

        SettingRow {
            required property var modelData

            label: modelData.label
            iconName: modelData.state === "ok" ? "emblem-checked" : "dialog-warning"
            Layout.fillWidth: true

            UqLabel {
                objectName: "apps-essential-" + modelData.id
                text: modelData.words
                color: lists.card.stateColor(modelData.state)
                wrapMode: Text.Wrap
                Layout.maximumWidth: 420
            }
        }
    }

    UqLabel {
        text: "Recently blocked"
        font.bold: true
        Layout.topMargin: 8
    }
    UqLabel {
        objectName: "apps-blocked-none"
        visible: !!lists.apps && lists.apps.blocked.length === 0
        text: lists.apps && lists.apps.mode === "block" ? "Nothing blocked lately." : "Nothing blocked lately. OpenSnitch only blocks apps a rule names, or every app you haven't allowed once you choose Block them."
        opacity: 0.7
        wrapMode: Text.Wrap
        Layout.fillWidth: true
    }
    Repeater {
        model: lists.apps ? lists.apps.blocked : []

        ColumnLayout {
            id: hit

            required property var modelData
            required property int index

            spacing: 0
            Layout.fillWidth: true

            SettingRow {
                label: hit.modelData.name
                iconName: "dialog-cancel"
                Layout.fillWidth: true

                UqLabel {
                    text: hit.modelData.detail
                    opacity: 0.7
                }
                QQC2.Button {
                    objectName: "apps-allow-" + hit.index
                    text: "Allow"
                    visible: hit.modelData.allowable
                    enabled: lists.usable
                    onClicked: lists.card.change("apps:blocked:" + hit.index, "app-allow:" + hit.modelData.app, hit.modelData.name + " can go online now.")
                }
            }
            Outcome {
                host: lists.card.host
                noteKey: "apps:blocked:" + hit.index
                Layout.fillWidth: true
            }
        }
    }

    UqLabel {
        text: "App rules"
        font.bold: true
        Layout.topMargin: 8
    }
    UqLabel {
        visible: !!lists.apps && lists.apps.rules.length === 0
        text: "No rules yet."
        opacity: 0.7
    }
    Repeater {
        model: lists.apps ? lists.apps.rules : []

        ColumnLayout {
            id: rule

            required property var modelData
            required property int index

            spacing: 0
            Layout.fillWidth: true

            SettingRow {
                label: rule.modelData.action + " " + rule.modelData.title
                iconName: rule.modelData.action === "Block" ? "dialog-cancel" : "dialog-ok"
                Layout.fillWidth: true

                QQC2.Switch {
                    objectName: "apps-rule-on-" + rule.index
                    checked: rule.modelData.enabled
                    enabled: lists.usable
                    Accessible.name: "Use rule " + rule.modelData.name
                    onToggled: {
                        const want = checked;
                        checked = Qt.binding(() => rule.modelData.enabled);
                        lists.card.change("apps:rule:" + rule.index, (want ? "rule-on:" : "rule-off:") + rule.modelData.name, want ? "Rule on." : "Rule off.");
                    }
                }
                QQC2.Button {
                    objectName: "apps-rule-remove-" + rule.index
                    text: "Remove"
                    icon.name: "list-remove"
                    enabled: lists.usable
                    onClicked: lists.card.change("apps:rule:" + rule.index, "rule-delete:" + rule.modelData.name, "Rule removed.")
                }
            }
            UqLabel {
                text: rule.modelData.detail
                opacity: 0.7
                elide: Text.ElideRight
                Layout.fillWidth: true
            }
            Outcome {
                host: lists.card.host
                noteKey: "apps:rule:" + rule.index
                Layout.fillWidth: true
            }
        }
    }
}

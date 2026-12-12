// The Hardening tab: how well the computer resists an attack beyond what the scanners catch. The
// system's own settings (System hardening), what starts on its own or runs from odd places (Threat
// check-up), and updates that fix known security issues. Each card reads when the tab is first shown.
import QtQuick
import QtQuick.Layouts
import org.uq.settings

SettingsTab {
    id: tab

    property var host

    title: "Hardening"
    iconName: "document-encrypt"

    HardeningCard {
        host: tab.host
    }

    CheckupCard {
        host: tab.host
    }

    UpdatesCard {
        host: tab.host
    }
}

// The quick-settings tile looks only while quick settings is open: each look starts oyst-cli.
import QtQuick
import QtTest

Item {
    id: root
    width: 360
    height: 60

    QtObject {
        id: view
        property bool shown: true
    }
    property int asked: 0
    property var shownIn: view
    readonly property var ctx: ({
        Theme: { text: "#fff", textMuted: "#aaa", success: "#0f0", error: "#f00", warning: "#ff0", surface: "#222",
                 surfaceAlt: "#333", accent: "#88f", accentText: "#000", border: "#555", radius: 8, fontSize: 11, fontUi: "sans" },
        UqText: uqText,
        view: root.shownIn,
        command: {
            run: function (id, args, cb) {
                root.asked++;
                cb({ code: 0, output: { state: "ok", scanning: false, last_scan_age_hours: 3 } });
            }
        }
    })
    Component {
        id: uqText
        Text {}
    }
    Loader {
        id: loader
        width: 360
        height: 40
    }

    TestCase {
        name: "OysterTile"
        when: windowShown

        function load(shownIn) {
            root.asked = 0;
            root.shownIn = shownIn;
            loader.source = "";
            loader.setSource(Qt.resolvedUrl("../../uq/widgets/oysterav/Widget.qml"), { ctx: root.ctx });
            compare(loader.status, Loader.Ready);
            return loader.item;
        }

        function test_looks_while_shown() {
            view.shown = true;
            const w = load(view);
            compare(root.asked, 1);
            compare(w.onScreen, true);
            view.shown = false;
            compare(w.onScreen, false);
            compare(root.asked, 1, "closing asks nothing");
            view.shown = true;
            compare(root.asked, 2, "asked again as it opens");
        }

        function test_an_older_uq_without_a_view_counts_as_open() {
            compare(load(undefined).onScreen, true);
        }
    }
}

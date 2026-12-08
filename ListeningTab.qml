import QtQuick
import QtQuick.Controls
import qs.Commons
import qs.Commons as Commons
import qs.Ui

// Listening: the ports this PC answers on, and how far each one reaches,
// read from the firewall's own rules. The widest first.
Column {
  id: tabRoot

  required property var app
  readonly property var view: app.views.listening || null
  readonly property var items: view ? view.items : []
  property bool showLocal: false
  readonly property int localCount: items.filter(function(i) { return i.exposure === "local" }).length
  readonly property var shown: showLocal ? items : items.filter(function(i) { return i.exposure !== "local" })
  readonly property int listMax: Style.space(440)

  spacing: Style.space(6)

  function scroll(dy) {
    flick.contentY = Math.max(0, Math.min(flick.contentHeight - flick.height, flick.contentY + dy * Style.space(40)))
  }

  function glyphFor(exposure) {
    var g = tabRoot.app.glyphs
    return exposure === "open" ? g.earth
      : exposure === "limited" || exposure === "network" ? g.lan
      : exposure === "blocked" ? g.lock
      : exposure === "tailnet" ? g.tailnet
      : exposure === "containers" ? g.server
      : g.monitor
  }

  function label(item) {
    if (item.exposure === "limited") return tabRoot.app.tr("listen.limited").arg(item.from.join(", "))
    if (item.exposure === "open" && item.from.length > 0 && item.from[0] !== "anyone")
      return tabRoot.app.tr("listen.open") + " (" + item.from.join(", ") + ")"
    return tabRoot.app.tr("listen." + item.exposure)
  }

  PlainText {
    visible: !tabRoot.view || tabRoot.items.length === 0
    width: parent.width
    wrapMode: Text.WordWrap
    dim: true
    foreground: tabRoot.app.fg
    font.family: tabRoot.app.ff
    text: !tabRoot.view ? tabRoot.app.tr("loading") : tabRoot.app.tr("listen.empty")
  }

  Flickable {
    id: flick
    visible: tabRoot.shown.length > 0
    width: parent.width
    height: Math.min(list.implicitHeight, tabRoot.listMax)
    contentWidth: width
    contentHeight: list.implicitHeight
    clip: true
    boundsBehavior: Flickable.StopAtBounds
    ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }

    Column {
      id: list
      width: flick.width - Style.space(10)
      spacing: Style.space(2)

      Repeater {
        model: tabRoot.shown

        delegate: Item {
          id: row

          required property var modelData
          readonly property bool open: modelData.exposure === "open"
          readonly property bool quiet: modelData.exposure === "local" || modelData.exposure === "blocked"
            || modelData.exposure === "containers"

          width: list.width
          height: lines.implicitHeight + Style.space(10)

          PlainText {
            id: icon
            anchors.left: parent.left
            anchors.leftMargin: Style.space(4)
            anchors.verticalCenter: parent.verticalCenter
            width: Style.space(22)
            text: tabRoot.glyphFor(row.modelData.exposure)
            foreground: row.open ? Commons.Color.urgent : tabRoot.app.fg
            dim: row.quiet
            font.family: tabRoot.app.ff
            font.pixelSize: Style.font.iconLarge
            elide: Text.ElideNone
          }

          Column {
            id: lines
            anchors.left: icon.right
            anchors.leftMargin: Style.space(8)
            anchors.right: parent.right
            anchors.rightMargin: Style.space(6)
            anchors.verticalCenter: parent.verticalCenter
            spacing: Style.space(2)

            Item {
              width: parent.width
              height: Math.max(portText.implicitHeight, reach.implicitHeight)

              PlainText {
                id: portText
                anchors.left: parent.left
                anchors.right: reach.left
                anchors.rightMargin: Style.space(10)
                text: row.modelData.port + "/" + row.modelData.proto + "   " + row.modelData.name
                foreground: tabRoot.app.fg
                dim: row.quiet
                font.family: tabRoot.app.ff
                font.features: { "tnum": 1 }
              }

              PlainText {
                id: reach
                anchors.right: parent.right
                width: Math.min(implicitWidth, parent.width * 0.55)
                text: tabRoot.label(row.modelData)
                foreground: row.open ? Commons.Color.urgent : tabRoot.app.fg
                dim: !row.open
                font.family: tabRoot.app.ff
                font.pixelSize: Style.font.caption
                horizontalAlignment: Text.AlignRight
              }
            }

            PlainText {
              width: parent.width
              text: row.modelData.addresses.join(", ")
              dim: true
              foreground: tabRoot.app.fg
              font.family: tabRoot.app.ff
              font.pixelSize: Style.font.caption
              elide: Text.ElideMiddle
            }
          }
        }
      }
    }
  }

  // The many ports only this PC can reach (dev servers, databases, agents)
  // stay folded away until asked for.
  PlainText {
    visible: tabRoot.localCount > 0
    width: parent.width
    topPadding: Style.space(4)
    text: tabRoot.showLocal ? tabRoot.app.tr("listen.hideLocal") : tabRoot.app.trn("listen.showLocal", tabRoot.localCount)
    foreground: Commons.Color.accent
    font.family: tabRoot.app.ff
    font.pixelSize: Style.font.bodySmall

    MouseArea {
      anchors.fill: parent
      cursorShape: Qt.PointingHandCursor
      onClicked: tabRoot.showLocal = !tabRoot.showLocal
    }
  }
}

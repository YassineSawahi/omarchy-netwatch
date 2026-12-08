import QtQuick
import QtQuick.Controls
import qs.Commons
import qs.Commons as Commons
import qs.Ui

// Blocked: every block made from this panel, newest first, how often each
// stopped something, Unblock on each, and the kill switch: Pause all.
Column {
  id: tabRoot

  required property var app
  readonly property var view: app.views["blocked"] || null
  readonly property var items: view ? view.items : []
  readonly property bool paused: view ? !!view.paused : false
  readonly property int listMax: Style.space(430)

  spacing: Style.space(8)

  function scroll(dy) {
    flick.contentY = Math.max(0, Math.min(flick.contentHeight - flick.height, flick.contentY + dy * Style.space(40)))
  }

  Item {
    visible: tabRoot.items.length > 0
    width: parent.width
    height: pauseButton.implicitHeight

    PlainText {
      anchors.left: parent.left
      anchors.right: pauseButton.left
      anchors.rightMargin: Style.space(8)
      anchors.verticalCenter: parent.verticalCenter
      text: tabRoot.paused ? tabRoot.app.tr("blocked.paused") : tabRoot.app.trn("blocked.count", tabRoot.items.length)
      foreground: tabRoot.paused ? Commons.Color.warning : tabRoot.app.fg
      dim: !tabRoot.paused
      font.family: tabRoot.app.ff
      font.pixelSize: Style.font.bodySmall
    }

    Button {
      id: pauseButton
      anchors.right: parent.right
      anchors.verticalCenter: parent.verticalCenter
      text: tabRoot.paused ? tabRoot.app.tr("blocked.resume") : tabRoot.app.tr("blocked.pause")
      iconText: tabRoot.paused ? tabRoot.app.glyphs.resume : tabRoot.app.glyphs.pause
      tooltipText: tabRoot.paused ? tabRoot.app.tr("blocked.resumeHint") : tabRoot.app.tr("blocked.pauseHint")
      foreground: tabRoot.app.fg
      fontFamily: tabRoot.app.ff
      fontSize: Style.font.bodySmall
      onClicked: tabRoot.app.pauseBlocks(!tabRoot.paused)
    }
  }

  PlainText {
    visible: !tabRoot.view || tabRoot.items.length === 0
    width: parent.width
    wrapMode: Text.WordWrap
    dim: true
    foreground: tabRoot.app.fg
    font.family: tabRoot.app.ff
    text: !tabRoot.view ? tabRoot.app.tr("loading") : tabRoot.app.tr("blocked.empty")
  }

  Flickable {
    id: flick
    visible: tabRoot.items.length > 0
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
        model: tabRoot.items

        delegate: Item {
          id: row

          required property var modelData
          readonly property bool live: row.modelData.state === "on" && !tabRoot.paused

          width: list.width
          height: lines.implicitHeight + Style.space(12)

          Rectangle {
            anchors.fill: parent
            radius: Style.cornerRadius
            color: rowMouse.containsMouse ? Style.hoverFillFor(tabRoot.app.fg, Commons.Color.accent) : "transparent"
          }

          MouseArea {
            id: rowMouse
            anchors.fill: parent
            hoverEnabled: true
            acceptedButtons: Qt.NoButton
          }

          PlainText {
            id: mark
            anchors.left: parent.left
            anchors.leftMargin: Style.space(4)
            y: lines.y + (title.implicitHeight - implicitHeight) / 2
            text: tabRoot.app.glyphs.block
            foreground: row.live || row.modelData.state === "error" ? Commons.Color.urgent : tabRoot.app.fg
            dim: !row.live && row.modelData.state !== "error"
            font.family: tabRoot.app.ff
            font.pixelSize: Style.font.bodySmall
            elide: Text.ElideNone
          }

          Column {
            id: lines
            anchors.left: mark.right
            anchors.leftMargin: Style.space(8)
            anchors.right: unblockButton.left
            anchors.rightMargin: Style.space(6)
            anchors.top: parent.top
            anchors.topMargin: Style.space(6)
            spacing: Style.space(2)

            PlainText {
              id: title
              width: parent.width
              text: row.modelData.appName + "  →  " + row.modelData.dest
              foreground: tabRoot.app.fg
              font.family: tabRoot.app.ff
              elide: Text.ElideMiddle
            }

            PlainText {
              width: parent.width
              text: {
                var m = row.modelData
                var parts = []
                if (m.state === "pending") parts.push(tabRoot.app.tr("blocked.pending"))
                if (m.state === "error") parts.push(tabRoot.app.tr("blocked.error"))
                if (m.every) parts.push(tabRoot.app.tr("blocked.every").arg(m.every))
                if (m.hits > 0) {
                  parts.push(tabRoot.app.trn("blocked.hits", m.hits))
                  parts.push(tabRoot.app.tr("blocked.last").arg(tabRoot.app.ago(m.lastHit)))
                } else {
                  parts.push(tabRoot.app.tr("blocked.noHits"))
                }
                parts.push(tabRoot.app.tr("blocked.added").arg(tabRoot.app.ago(m.created)))
                return parts.join("  ·  ")
              }
              foreground: row.modelData.state === "error" ? Commons.Color.urgent : tabRoot.app.fg
              dim: row.modelData.state !== "error"
              wrapMode: Text.WordWrap
              maximumLineCount: 2
              font.family: tabRoot.app.ff
              font.pixelSize: Style.font.caption
            }

            PlainText {
              width: parent.width
              text: tabRoot.app.where(row.modelData)
              dim: true
              foreground: tabRoot.app.fg
              font.family: tabRoot.app.ff
              font.pixelSize: Style.font.caption
              elide: Text.ElideMiddle
            }
          }

          PanelActionButton {
            id: unblockButton
            anchors.right: parent.right
            anchors.rightMargin: Style.space(2)
            y: lines.y + (title.implicitHeight - height) / 2
            iconText: tabRoot.app.glyphs.unblock
            tooltipText: tabRoot.app.tr("action.unblock")
            foreground: tabRoot.app.fg
            fontFamily: tabRoot.app.ff
            onClicked: tabRoot.app.unblock(row.modelData.id)
          }
        }
      }
    }
  }
}

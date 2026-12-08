import QtQuick
import QtQuick.Controls
import qs.Commons
import qs.Commons as Commons
import qs.Ui

// Activity: every app that connected somewhere in the last 15 minutes, the
// latest first. Click an app to see where it went.
Column {
  id: tabRoot

  required property var app
  readonly property var view: app.views.activity || null
  readonly property var apps: view ? view.apps : []
  readonly property int listMax: Style.space(470)

  spacing: Style.space(6)

  function scroll(dy) {
    flick.contentY = Math.max(0, Math.min(flick.contentHeight - flick.height, flick.contentY + dy * Style.space(40)))
  }

  PlainText {
    visible: !tabRoot.view || tabRoot.apps.length === 0
    width: parent.width
    wrapMode: Text.WordWrap
    dim: true
    foreground: tabRoot.app.fg
    font.family: tabRoot.app.ff
    text: !tabRoot.view ? tabRoot.app.tr("loading") : tabRoot.app.tr("activity.empty")
  }

  Flickable {
    id: flick
    visible: tabRoot.apps.length > 0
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
      spacing: Style.space(1)

      Repeater {
        model: tabRoot.apps

        delegate: Column {
          id: block

          required property var modelData
          readonly property bool open: !!tabRoot.app.expanded[modelData.id]

          width: list.width

          // The app: verdict, name, how many connections.
          Item {
            width: parent.width
            height: Math.max(nameText.implicitHeight, Style.space(18)) + Style.space(12)

            Rectangle {
              anchors.fill: parent
              radius: Style.cornerRadius
              color: headMouse.containsMouse ? Style.hoverFillFor(tabRoot.app.fg, Commons.Color.accent) : "transparent"
            }

            MouseArea {
              id: headMouse
              anchors.fill: parent
              hoverEnabled: true
              cursorShape: Qt.PointingHandCursor
              onClicked: tabRoot.app.toggleExpanded(block.modelData.id)
            }

            PlainText {
              id: chevron
              anchors.left: parent.left
              anchors.leftMargin: Style.space(4)
              anchors.verticalCenter: parent.verticalCenter
              width: Style.space(16)
              text: block.open ? tabRoot.app.glyphs.down : tabRoot.app.glyphs.right
              rotation: !block.open && Commons.I18n.rightToLeft ? 180 : 0
              dim: true
              foreground: tabRoot.app.fg
              font.family: tabRoot.app.ff
              elide: Text.ElideNone
            }

            LevelDot {
              id: dot
              anchors.left: chevron.right
              anchors.leftMargin: Style.space(4)
              anchors.verticalCenter: parent.verticalCenter
              level: block.modelData.level
              foreground: tabRoot.app.fg
            }

            PlainText {
              id: nameText
              anchors.left: dot.right
              anchors.leftMargin: Style.space(8)
              anchors.right: tagText.left
              anchors.rightMargin: Style.space(8)
              anchors.verticalCenter: parent.verticalCenter
              text: block.modelData.name
              foreground: tabRoot.app.fg
              font.family: tabRoot.app.ff
            }

            PlainText {
              id: tagText
              anchors.right: countText.left
              anchors.rightMargin: Style.space(10)
              anchors.verticalCenter: parent.verticalCenter
              text: block.modelData.newApp ? tabRoot.app.tr("activity.newApp")
                : block.modelData.trustAll ? tabRoot.app.tr("activity.anywhere") : ""
              foreground: block.modelData.newApp ? Commons.Color.warning : tabRoot.app.fg
              dim: !block.modelData.newApp
              font.family: tabRoot.app.ff
              font.pixelSize: Style.font.caption
              elide: Text.ElideNone
            }

            PlainText {
              id: countText
              anchors.right: parent.right
              anchors.rightMargin: Style.space(6)
              anchors.verticalCenter: parent.verticalCenter
              text: "×" + tabRoot.app.num(block.modelData.count)
              dim: true
              foreground: tabRoot.app.fg
              font.family: tabRoot.app.ff
              font.pixelSize: Style.font.bodySmall
              font.features: { "tnum": 1 }
              elide: Text.ElideNone
            }
          }

          // Where it went.
          Column {
            visible: block.open
            width: parent.width
            bottomPadding: Style.space(6)
            spacing: Style.space(1)

            PlainText {
              width: parent.width
              leftPadding: Style.space(44)
              rightPadding: Style.space(6)
              text: tabRoot.app.where(block.modelData)
              dim: true
              foreground: tabRoot.app.fg
              font.family: tabRoot.app.ff
              font.pixelSize: Style.font.caption
              elide: Text.ElideMiddle
            }

            Repeater {
              model: block.open ? block.modelData.dests : []

              delegate: Column {
                id: drow

                required property var modelData
                readonly property bool canTrust: (modelData.level === "new" || modelData.level === "bad") && modelData.pair > 0
                readonly property int appId: block.modelData.id
                // The buttons show on hover, and always where there is something to act on.
                readonly property bool showActions: rowHover.hovered || canTrust || !!modelData.verdict || !!modelData.block

                width: block.width
                bottomPadding: verdict.visible ? Style.space(4) : 0

                HoverHandler { id: rowHover }

                Item {
                  width: parent.width
                  height: Math.max(hostText.implicitHeight, buttons.height) + Style.space(6)

                  LevelDot {
                    id: ddot
                    x: Style.space(32)
                    anchors.verticalCenter: parent.verticalCenter
                    level: drow.modelData.level
                    foreground: tabRoot.app.fg
                  }

                  PlainText {
                    id: hostText
                    anchors.left: ddot.right
                    anchors.leftMargin: Style.space(8)
                    anchors.verticalCenter: parent.verticalCenter
                    width: Math.min(implicitWidth, metaText.x - x - Style.space(8))
                    text: drow.modelData.host || drow.modelData.dest
                    foreground: tabRoot.app.fg
                    font.family: tabRoot.app.ff
                    font.pixelSize: Style.font.bodySmall
                    elide: Text.ElideMiddle
                  }

                  // A bare address says nothing; the network that owns it does.
                  PlainText {
                    visible: !drow.modelData.host && !!drow.modelData.owner
                    anchors.left: hostText.right
                    anchors.leftMargin: Style.space(8)
                    anchors.right: metaText.left
                    anchors.rightMargin: Style.space(8)
                    anchors.verticalCenter: parent.verticalCenter
                    text: drow.modelData.owner || ""
                    dim: true
                    foreground: tabRoot.app.fg
                    font.family: tabRoot.app.ff
                    font.pixelSize: Style.font.caption
                  }

                  PlainText {
                    id: metaText
                    anchors.right: buttons.left
                    anchors.rightMargin: Style.space(6)
                    anchors.verticalCenter: parent.verticalCenter
                    text: {
                      var parts = [drow.modelData.ports.map(function(p) { return ":" + p }).join(" ")]
                      if (drow.modelData.count > 1) parts.push("×" + tabRoot.app.num(drow.modelData.count))
                      if (drow.modelData.blocked > 0) parts.push(tabRoot.app.tr("activity.blocked"))
                      parts.push(tabRoot.app.ago(drow.modelData.last))
                      return parts.join("  ")
                    }
                    dim: true
                    foreground: tabRoot.app.fg
                    font.family: tabRoot.app.ff
                    font.pixelSize: Style.font.caption
                    font.features: { "tnum": 1 }
                    elide: Text.ElideNone
                  }

                  Row {
                    id: buttons
                    anchors.right: parent.right
                    anchors.verticalCenter: parent.verticalCenter
                    spacing: Style.space(2)

                    PanelActionButton {
                      opacity: drow.showActions ? 1 : 0
                      enabled: drow.showActions
                      iconText: tabRoot.app.glyphs.ask
                      tooltipText: tabRoot.app.tr("action.ask")
                      foreground: tabRoot.app.fg
                      fontFamily: tabRoot.app.ff
                      onClicked: tabRoot.app.askClaude(block.modelData.id, drow.modelData.dest)
                    }

                    PanelActionButton {
                      visible: drow.canTrust
                      iconText: tabRoot.app.glyphs.check
                      tooltipText: tabRoot.app.tr("action.trust")
                      foreground: tabRoot.app.fg
                      fontFamily: tabRoot.app.ff
                      onClicked: tabRoot.app.send("trust_pair", { pair: drow.modelData.pair })
                    }

                    BlockButton {
                      app: tabRoot.app
                      block: drow.modelData.block || null
                      blockable: drow.modelData.blockable || ""
                      appId: drow.appId
                      dest: drow.modelData.dest
                      shown: drow.showActions
                    }
                  }
                }

                VerdictLine {
                  id: verdict
                  x: Style.space(48)
                  width: parent.width - x - Style.space(6)
                  app: tabRoot.app
                  verdict: drow.modelData.verdict || null
                  appId: block.modelData.id
                  dest: drow.modelData.dest
                }
              }
            }

            PlainText {
              visible: block.modelData.more > 0
              width: parent.width
              leftPadding: Style.space(48)
              text: tabRoot.app.trn("activity.more", block.modelData.more)
              dim: true
              foreground: tabRoot.app.fg
              font.family: tabRoot.app.ff
              font.pixelSize: Style.font.caption
            }
          }
        }
      }
    }
  }
}

import QtQuick
import QtQuick.Controls
import qs.Commons
import qs.Commons as Commons
import qs.Ui

// New: places an app connected to for the first time since learning ended,
// the last seven days, unseen ones first.
Column {
  id: tabRoot

  required property var app
  readonly property var view: app.views["new"] || null
  readonly property var items: view ? view.items : []
  readonly property int unseen: items.filter(function(i) { return !i.reviewed }).length
  readonly property int listMax: Style.space(430)

  spacing: Style.space(8)

  function scroll(dy) {
    flick.contentY = Math.max(0, Math.min(flick.contentHeight - flick.height, flick.contentY + dy * Style.space(40)))
  }

  Item {
    visible: tabRoot.unseen > 0
    width: parent.width
    height: seenAll.implicitHeight

    PlainText {
      anchors.left: parent.left
      anchors.right: seenAll.left
      anchors.rightMargin: Style.space(8)
      anchors.verticalCenter: parent.verticalCenter
      text: tabRoot.app.trn("new.count", tabRoot.unseen)
      dim: true
      foreground: tabRoot.app.fg
      font.family: tabRoot.app.ff
      font.pixelSize: Style.font.bodySmall
    }

    Button {
      id: seenAll
      anchors.right: parent.right
      anchors.verticalCenter: parent.verticalCenter
      text: tabRoot.app.tr("action.seenAll")
      iconText: tabRoot.app.glyphs.checkAll
      foreground: tabRoot.app.fg
      fontFamily: tabRoot.app.ff
      fontSize: Style.font.bodySmall
      onClicked: tabRoot.app.send("seen_all", {})
    }
  }

  PlainText {
    visible: !tabRoot.view || tabRoot.items.length === 0
    width: parent.width
    wrapMode: Text.WordWrap
    dim: true
    foreground: tabRoot.app.fg
    font.family: tabRoot.app.ff
    text: !tabRoot.view ? tabRoot.app.tr("loading")
      : tabRoot.app.learning ? tabRoot.app.tr("new.emptyLearning").arg(tabRoot.app.span(tabRoot.app.learningLeft))
      : tabRoot.app.tr("new.empty")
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

          width: list.width
          height: lines.implicitHeight + Style.space(12)
          opacity: modelData.reviewed ? 0.62 : 1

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

          LevelDot {
            id: dot
            anchors.left: parent.left
            anchors.leftMargin: Style.space(6)
            y: Style.space(6) + (title.implicitHeight - height) / 2
            level: row.modelData.level
            foreground: tabRoot.app.fg
          }

          Column {
            id: lines
            anchors.left: dot.right
            anchors.leftMargin: Style.space(8)
            anchors.right: actions.left
            anchors.rightMargin: Style.space(6)
            anchors.top: parent.top
            anchors.topMargin: Style.space(6)
            spacing: Style.space(2)

            PlainText {
              id: title
              width: parent.width
              text: row.modelData.appName + "  →  " + (row.modelData.host || row.modelData.dest)
              foreground: tabRoot.app.fg
              font.family: tabRoot.app.ff
              elide: Text.ElideMiddle
            }

            PlainText {
              id: metaLine
              width: parent.width
              text: {
                // The reasons to look come first, so they are never the part cut off.
                var m = row.modelData
                var parts = []
                if (m.listed) parts.push(tabRoot.app.tr("listed." + m.listed))
                if (m.odd) parts.push(tabRoot.app.tr("odd." + m.odd))
                if (m.block) parts.push(tabRoot.app.tr("new.blocked"))
                if (!m.host && m.owner) parts.push(m.owner)
                parts.push(":" + row.modelData.port + " " + row.modelData.proto,
                           tabRoot.app.tr("new.firstSeen").arg(tabRoot.app.ago(row.modelData.first)),
                           tabRoot.app.trn("new.times", row.modelData.hits))
                return parts.join("  ·  ")
              }
              foreground: row.modelData.odd || row.modelData.listed ? Commons.Color.urgent : tabRoot.app.fg
              dim: !row.modelData.odd && !row.modelData.listed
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

            VerdictLine {
              width: parent.width
              app: tabRoot.app
              verdict: row.modelData.verdict || null
              appId: row.modelData.app
              dest: row.modelData.dest
            }
          }

          Row {
            id: actions
            anchors.right: parent.right
            anchors.rightMargin: Style.space(2)
            y: lines.y + Math.max(0, (title.implicitHeight + metaLine.implicitHeight + lines.spacing - height) / 2)
            spacing: Style.space(2)

            PanelActionButton {
              iconText: tabRoot.app.glyphs.ask
              tooltipText: tabRoot.app.tr("action.ask")
              foreground: tabRoot.app.fg
              fontFamily: tabRoot.app.ff
              onClicked: tabRoot.app.askClaude(row.modelData.app, row.modelData.dest)
            }

            PanelActionButton {
              iconText: tabRoot.app.glyphs.check
              tooltipText: tabRoot.app.tr("action.trust")
              foreground: tabRoot.app.fg
              fontFamily: tabRoot.app.ff
              onClicked: tabRoot.app.send("trust_pair", { pair: row.modelData.pair })
            }

            PanelActionButton {
              iconText: tabRoot.app.glyphs.trustApp
              tooltipText: tabRoot.app.tr("action.trustApp")
              foreground: tabRoot.app.fg
              fontFamily: tabRoot.app.ff
              onClicked: tabRoot.app.send("trust_app", { app: row.modelData.app })
            }

            BlockButton {
              app: tabRoot.app
              block: row.modelData.block || null
              blockable: row.modelData.blockable || ""
              appId: row.modelData.app
              dest: row.modelData.dest
            }
          }
        }
      }
    }
  }

  // Questions before a new program goes online: when they start, and the switch.
  Item {
    readonly property var ask: tabRoot.app.summary.ask || null

    visible: !!ask
    width: parent.width
    height: Math.max(askText.implicitHeight, askSwitch.implicitHeight) + Style.space(6)

    PlainText {
      id: askText
      readonly property var ask: parent.ask
      anchors.left: parent.left
      anchors.right: askSwitch.left
      anchors.rightMargin: Style.space(10)
      anchors.bottom: parent.bottom
      wrapMode: Text.WordWrap
      maximumLineCount: 3
      dim: true
      foreground: tabRoot.app.fg
      font.family: tabRoot.app.ff
      font.pixelSize: Style.font.caption
      text: !ask ? ""
        : ask.quietUntil > tabRoot.app.now ? tabRoot.app.tr("ask.quiet").arg(tabRoot.app.span(ask.quietUntil - tabRoot.app.now))
        : ask.mode === "off" ? tabRoot.app.tr("ask.off")
        : ask.active ? tabRoot.app.tr("ask.on")
        : tabRoot.app.tr("ask.waiting").arg(tabRoot.app.span(Math.max(60, ask.starts - tabRoot.app.now)))
    }

    Button {
      id: askSwitch
      readonly property var ask: parent.ask
      anchors.right: parent.right
      anchors.bottom: parent.bottom
      readonly property bool quiet: !!ask && ask.quietUntil > tabRoot.app.now
      text: !ask ? "" : quiet ? tabRoot.app.tr("ask.endQuiet")
        : ask.mode === "off" ? tabRoot.app.tr("ask.turnOn")
        : ask.active ? tabRoot.app.tr("ask.turnOff") : tabRoot.app.tr("ask.startNow")
      tooltipText: tabRoot.app.tr("ask.hint")
      foreground: tabRoot.app.fg
      fontFamily: tabRoot.app.ff
      fontSize: Style.font.caption
      verticalPadding: Style.space(2)
      onClicked: quiet ? tabRoot.app.setQuiet(0)
        : tabRoot.app.setAskMode(!ask || ask.mode === "off" ? "auto" : ask.active ? "off" : "on")
    }
  }

  // The known-bad lists: what they are, how fresh, and the switch for their downloads.
  Item {
    readonly property var feeds: tabRoot.app.summary.feeds || null

    visible: !!feeds
    width: parent.width
    height: Math.max(feedText.implicitHeight, feedSwitch.implicitHeight) + Style.space(6)

    PlainText {
      id: feedText
      readonly property var feeds: parent.feeds
      anchors.left: parent.left
      anchors.right: feedSwitch.left
      anchors.rightMargin: Style.space(10)
      anchors.bottom: parent.bottom
      wrapMode: Text.WordWrap
      maximumLineCount: 3
      dim: true
      foreground: tabRoot.app.fg
      font.family: tabRoot.app.ff
      font.pixelSize: Style.font.caption
      text: !feeds ? ""
        : !feeds.enabled ? tabRoot.app.tr(feeds.ready ? "feeds.off" : "feeds.offEmpty")
        : feeds.error ? (feeds.updated ? tabRoot.app.tr("feeds.failed").arg(tabRoot.app.ago(feeds.updated))
                                       : tabRoot.app.tr("feeds.failedEmpty"))
        : feeds.updated && feeds.ready ? tabRoot.app.tr("feeds.updated").arg(tabRoot.app.ago(feeds.updated))
        : tabRoot.app.tr("feeds.loading")
    }

    Button {
      id: feedSwitch
      anchors.right: parent.right
      anchors.bottom: parent.bottom
      text: parent.feeds && parent.feeds.enabled ? tabRoot.app.tr("feeds.turnOff") : tabRoot.app.tr("feeds.turnOn")
      tooltipText: tabRoot.app.tr("feeds.hint")
      foreground: tabRoot.app.fg
      fontFamily: tabRoot.app.ff
      fontSize: Style.font.caption
      verticalPadding: Style.space(2)
      onClicked: tabRoot.app.setFeeds(!(parent.feeds && parent.feeds.enabled))
    }
  }
}

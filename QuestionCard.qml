import QtQuick
import Quickshell
import Quickshell.Wayland
import qs.Commons
import qs.Commons as Commons
import qs.Ui

// A question on screen. A program going online for the first time (or anything
// going somewhere on a known-bad list) is held until this is answered, and no
// answer lets it through. A layer surface that never takes the keyboard, so it
// can't swallow what you are typing; the widget creates it only while there is
// a question and no fullscreen window.
PanelWindow {
  id: win

  required property var app   // the bar widget
  readonly property var q: app.questions.length > 0 ? app.questions[0] : null
  readonly property int waiting: Math.max(0, app.questions.length - 1)
  property real now: Date.now() / 1000
  readonly property int secondsLeft: q ? Math.max(0, Math.ceil(q.deadline - now)) : 0
  readonly property bool urgent: !!q && (q.reason === "listed" || !!q.odd)
  readonly property color tone: urgent ? Commons.Color.urgent : Commons.Color.warning

  screen: app.barScreen
  color: "transparent"
  WlrLayershell.namespace: "omarchy-netwatch-question"
  WlrLayershell.layer: WlrLayer.Overlay
  WlrLayershell.keyboardFocus: WlrKeyboardFocus.None
  exclusionMode: ExclusionMode.Ignore
  anchors.top: true
  margins.top: app.cardTop
  implicitWidth: card.width + Style.space(16)
  implicitHeight: card.height + Style.space(16)

  Timer {
    interval: 250
    repeat: true
    running: true
    onTriggered: win.now = Date.now() / 1000
  }

  // Someone reading the card gets longer (the backend caps it).
  Timer {
    interval: 4000
    repeat: true
    triggeredOnStart: true
    running: hover.hovered && !!win.q
    onTriggered: win.app.keepQuestion(win.q.id)
  }

  Rectangle {
    id: card

    property bool shown: false
    Component.onCompleted: shown = true

    x: Style.space(8)
    y: Style.space(8)
    width: Style.space(460)
    height: body.implicitHeight + Style.space(36)
    radius: Style.cornerRadius
    color: Commons.Color.popups.background
    border.color: win.urgent ? Commons.Color.urgent : Commons.Color.popups.border
    border.width: Math.max(1, Style.space(2))
    clip: true

    opacity: shown ? 1 : 0
    scale: shown ? 1 : 0.97
    Behavior on opacity { NumberAnimation { duration: Style.duration(180); easing.type: Easing.OutCubic } }
    Behavior on scale {
      NumberAnimation { duration: Style.duration(180); easing.type: Easing.Bezier; easing.bezierCurve: Style.easeOut }
    }

    HoverHandler { id: hover }

    Column {
      id: body
      x: Style.space(18)
      y: Style.space(16)
      width: card.width - Style.space(36)
      spacing: Style.space(6)

      Item {
        width: parent.width
        height: Math.max(title.implicitHeight, mark.implicitHeight)

        PlainText {
          id: mark
          anchors.left: parent.left
          anchors.verticalCenter: parent.verticalCenter
          text: win.urgent ? win.app.glyphs.bad : win.app.glyphs.alert
          foreground: win.tone
          font.family: win.app.ff
          font.pixelSize: Style.font.body
          elide: Text.ElideNone
        }

        PlainText {
          id: title
          anchors.left: mark.right
          anchors.leftMargin: Style.space(8)
          anchors.right: more.left
          anchors.rightMargin: Style.space(8)
          anchors.verticalCenter: parent.verticalCenter
          text: win.q ? win.app.tr("question." + win.q.reason) : ""
          foreground: win.tone
          font.family: win.app.ff
          font.pixelSize: Style.font.bodySmall
          font.bold: true
        }

        PlainText {
          id: more
          anchors.right: parent.right
          anchors.verticalCenter: parent.verticalCenter
          visible: win.waiting > 0
          text: win.app.trn("question.waiting", win.waiting)
          dim: true
          foreground: win.app.fg
          font.family: win.app.ff
          font.pixelSize: Style.font.caption
        }
      }

      PlainText {
        width: parent.width
        text: win.q ? win.q.appName + "  →  " + (win.q.host || win.q.dest) : ""
        foreground: win.app.fg
        font.family: win.app.ff
        font.pixelSize: Style.font.body
      }

      PlainText {
        width: parent.width
        text: {
          var q = win.q
          if (!q) return ""
          var parts = []
          if (q.listed) parts.push(win.app.tr("listed." + q.listed))
          if (q.odd) parts.push(win.app.tr("odd." + q.odd))
          parts.push(":" + q.port + " " + q.proto)
          if (q.owner) parts.push(q.owner)
          return parts.join("  ·  ")
        }
        foreground: win.urgent ? Commons.Color.urgent : win.app.fg
        dim: !win.urgent
        wrapMode: Text.WordWrap
        maximumLineCount: 2
        font.family: win.app.ff
        font.pixelSize: Style.font.caption
      }

      PlainText {
        width: parent.width
        text: win.q ? win.app.where(win.q) : ""
        dim: true
        foreground: win.app.fg
        elide: Text.ElideMiddle
        font.family: win.app.ff
        font.pixelSize: Style.font.caption
      }

      VerdictLine {
        width: parent.width
        app: win.app
        verdict: win.q ? win.q.verdict : null
        appId: win.q ? win.q.appId : 0
        dest: win.q ? win.q.dest : ""
      }

      Item { width: 1; height: Style.space(2) }

      Row {
        id: buttons
        spacing: Style.space(6)

        Button {
          text: win.app.tr("question.allow")
          iconText: win.app.glyphs.check
          tooltipText: win.app.tr("question.allowHint")
          bordered: true
          foreground: win.app.fg
          fontFamily: win.app.ff
          fontSize: Style.font.caption
          iconSize: Style.font.bodySmall
          onClicked: win.app.answerQuestion(win.q.id, "allow")
        }

        Button {
          visible: !!win.q && win.q.blockable === ""
          text: win.app.tr("question.block")
          iconText: win.app.glyphs.block
          tooltipText: win.app.tr("question.blockHint")
          bordered: true
          foreground: Commons.Color.urgent
          fontFamily: win.app.ff
          fontSize: Style.font.caption
          iconSize: Style.font.bodySmall
          onClicked: win.app.answerQuestion(win.q.id, "block")
        }

        Button {
          visible: !!win.q && !win.q.verdict
          enabled: !!win.q && win.q.appId > 0   // until its first event arrives, a second or so
          opacity: enabled ? 1 : 0.5
          text: win.app.tr("question.ask")
          iconText: win.app.glyphs.ask
          tooltipText: win.app.tr("question.askHint")
          foreground: win.app.fg
          fontFamily: win.app.ff
          fontSize: Style.font.caption
          iconSize: Style.font.bodySmall
          onClicked: {
            win.app.keepQuestion(win.q.id)
            win.app.askClaude(win.q.appId, win.q.dest)
          }
        }

        Button {
          text: win.app.tr("question.later")
          tooltipText: win.app.tr("question.laterHint")
          foreground: win.app.fg
          fontFamily: win.app.ff
          fontSize: Style.font.caption
          onClicked: win.app.answerQuestion(win.q.id, "later")
        }
      }

      Item {
        width: parent.width
        height: Math.max(countdown.implicitHeight, quietButton.implicitHeight)

        PlainText {
          id: countdown
          anchors.left: parent.left
          anchors.right: quietButton.left
          anchors.rightMargin: Style.space(8)
          anchors.verticalCenter: parent.verticalCenter
          elide: Text.ElideRight
          text: win.app.tr("question.countdown").arg(win.app.num(win.secondsLeft))
          dim: true
          foreground: win.app.fg
          font.family: win.app.ff
          font.pixelSize: Style.font.caption
          font.features: { "tnum": 1 }
        }

        Button {
          id: quietButton
          anchors.right: parent.right
          anchors.verticalCenter: parent.verticalCenter
          text: win.app.tr("question.quiet")
          tooltipText: win.app.tr("question.quietHint")
          foreground: win.app.fg
          fontFamily: win.app.ff
          fontSize: Style.font.caption
          verticalPadding: Style.space(2)
          onClicked: win.app.setQuiet(60)
        }
      }
    }

    // Time left, shrinking along the bottom edge.
    Rectangle {
      anchors.bottom: parent.bottom
      anchors.bottomMargin: Math.max(1, Style.space(2))
      x: card.radius
      height: Style.space(3)
      radius: height / 2
      width: win.q ? (card.width - card.radius * 2) * Math.min(1, win.secondsLeft / Math.max(1, win.q.seconds)) : 0
      color: win.tone
      opacity: 0.7
      Behavior on width { NumberAnimation { duration: Style.duration(250) } }
    }
  }
}

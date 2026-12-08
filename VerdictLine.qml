import QtQuick
import qs.Commons
import qs.Commons as Commons
import qs.Ui

// What Claude made of one destination, under its row: "Asking Claude…", then
// its one-line verdict (or why it couldn't answer), with "Dig in" to talk it
// through in a terminal. The verdict comes from the backend as
// { state: asking|done|error, level: ok|check|bad, line, error }.
Item {
  id: verdictRoot

  required property var app   // the bar widget
  property var verdict: null
  property int appId: 0
  property string dest: ""

  readonly property string phase: verdict ? verdict.state : ""
  readonly property bool done: !!verdict && phase === "done"   // the card's verdict can go from one to none
  readonly property color tone: !done || !verdict ? app.fg
    : verdict.level === "bad" ? Commons.Color.urgent
    : verdict.level === "check" ? Commons.Color.warning
    : app.fg

  visible: phase !== ""
  implicitHeight: visible ? Math.max(body.implicitHeight, digIn.visible ? digIn.y + digIn.height : 0) : 0

  PlainText {
    id: mark
    anchors.left: parent.left
    y: Math.max(0, (body.firstLineHeight - implicitHeight) / 2)
    width: Style.space(18)
    text: verdictRoot.phase === "asking" ? verdictRoot.app.glyphs.asking
      : !verdictRoot.done ? verdictRoot.app.glyphs.verdictCheck
      : (verdictRoot.verdict || {}).level === "bad" ? verdictRoot.app.glyphs.verdictBad
      : (verdictRoot.verdict || {}).level === "check" ? verdictRoot.app.glyphs.verdictCheck
      : verdictRoot.app.glyphs.verdictOk
    foreground: verdictRoot.tone
    dim: !verdictRoot.done || (verdictRoot.verdict || {}).level === "ok"
    font.family: verdictRoot.app.ff
    font.pixelSize: Style.font.bodySmall
    elide: Text.ElideNone
  }

  PlainText {
    id: body

    readonly property real firstLineHeight: metrics.height

    anchors.left: mark.right
    anchors.right: digIn.visible ? digIn.left : parent.right
    anchors.rightMargin: digIn.visible ? Style.space(8) : 0
    anchors.top: parent.top
    text: verdictRoot.phase === "asking" ? verdictRoot.app.tr("verdict.asking")
      : verdictRoot.done ? verdictRoot.app.tr("verdict.said").arg((verdictRoot.verdict || {}).line)
      : verdictRoot.phase === "error" ? verdictRoot.app.tr("verdict.error." + ((verdictRoot.verdict || {}).error || "failed"))
      : ""
    foreground: verdictRoot.tone
    dim: !verdictRoot.done || (verdictRoot.verdict || {}).level === "ok"
    wrapMode: Text.WordWrap
    maximumLineCount: 3
    font.family: verdictRoot.app.ff
    font.pixelSize: Style.font.caption

    FontMetrics { id: metrics; font: body.font }
  }

  Button {
    id: digIn
    visible: verdictRoot.phase === "done" || verdictRoot.phase === "error"
    anchors.right: parent.right
    y: Math.round((body.firstLineHeight - height) / 2)   // level with the first line of the verdict
    text: verdictRoot.app.tr("verdict.digIn")
    iconText: verdictRoot.app.glyphs.chat
    tooltipText: verdictRoot.app.tr("verdict.digInHint")
    foreground: verdictRoot.app.fg
    fontFamily: verdictRoot.app.ff
    fontSize: Style.font.caption
    iconSize: Style.font.bodySmall
    verticalPadding: Style.space(2)
    onClicked: verdictRoot.app.chatClaude(verdictRoot.appId, verdictRoot.dest)
  }
}

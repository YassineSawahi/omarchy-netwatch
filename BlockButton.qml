import QtQuick
import qs.Commons
import qs.Commons as Commons
import qs.Ui

// Block, or unblock, one app reaching one destination. Red while the block is
// in place, faded while it waits for OpenSnitch or blocking is paused. Hidden
// where blocking isn't offered: protected apps and this PC.
PanelActionButton {
  id: blockButton

  required property var app
  property var block: null        // { id, state: pending|on|paused|error } or null
  property string blockable: ""   // "" when a block may be made, else why not
  property int appId: 0
  property string dest: ""
  property bool shown: true       // the Activity tab shows its buttons on hover

  readonly property string phase: block ? block.state : ""

  visible: !!block || blockable === ""
  enabled: shown
  opacity: !shown ? 0 : phase === "pending" || phase === "paused" ? 0.6 : 1
  iconText: app.glyphs.block
  foreground: phase === "on" || phase === "error" ? Commons.Color.urgent : app.fg
  fontFamily: app.ff
  tooltipText: phase === "" ? app.tr("action.block")
    : phase === "pending" ? app.tr("action.blockPending")
    : phase === "paused" ? app.tr("action.blockPaused")
    : phase === "error" ? app.tr("action.blockError")
    : app.tr("action.blocked")
  onClicked: {
    if (blockButton.block) blockButton.app.unblock(blockButton.block.id)
    else blockButton.app.blockDest(blockButton.appId, blockButton.dest)
  }
}

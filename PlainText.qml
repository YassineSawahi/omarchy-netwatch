import QtQuick
import qs.Commons

// Every label in the panel shows text as typed: app names, paths and host
// names come from other programs and DNS answers, and must never be read as
// markup.
Text {
  property bool dim: false
  property color foreground: Commons.Color.popups.text

  textFormat: Text.PlainText
  color: dim ? Util.alpha(foreground, 0.62) : foreground
  font.family: Style.font.family
  font.pixelSize: Style.font.body
  elide: Text.ElideRight
}

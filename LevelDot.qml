import QtQuick
import qs.Commons
import qs.Commons as Commons

// The verdict on one app or destination: grey when normal, the theme's warning
// color when new, urgent when something about it looks wrong.
Rectangle {
  property string level: "ok"
  property color foreground: Commons.Color.popups.text

  implicitWidth: Style.space(8)
  implicitHeight: Style.space(8)
  radius: width / 2
  color: level === "bad" ? Commons.Color.urgent
    : level === "new" || level === "warn" ? Commons.Color.warning
    : level === "seen" ? Util.alpha(Commons.Color.warning, 0.45)
    : Util.alpha(foreground, 0.28)
}

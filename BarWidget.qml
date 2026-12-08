import QtQuick
import Quickshell
import Quickshell.Hyprland
import Quickshell.Io
import qs.Commons
import qs.Commons as Commons
import qs.Ui

// Connection Guard: which app connects to where.
//
// OpenSnitch's daemon sees every new connection on this PC and reports it to
// netwatch (backend/netwatch.py), a small user service. This widget keeps one
// socket open to that service: a shield in the bar, and a panel with recent
// activity, places an app has never connected to before, and what listens on
// this PC. Phase 1 only watches; nothing here blocks anything.
BarWidget {
  id: root
  moduleName: "io.github.yassinesawahi.netwatch"

  property string socketPath: Quickshell.env("XDG_RUNTIME_DIR") + "/io.github.yassinesawahi.netwatch/ctl.sock"

  // Nerd Font (Material Design) glyphs.
  readonly property var glyphs: ({
    ok: "\u{F0CC8}", learning: "\u{F11A3}", alert: "\u{F0ECD}", bad: "\u{F0ECC}", off: "\u{F099C}",
    right: "\u{F0142}", down: "\u{F0140}", check: "\u{F012C}", checkAll: "\u{F012D}",
    earth: "\u{F01E7}", lan: "\u{F0317}", lock: "\u{F0341}", monitor: "\u{F0379}",
    server: "\u{F048D}", trustApp: "\u{F0BE2}", tailnet: "\u{F0D34}",
    ask: "\u{F0674}", chat: "\u{F018D}", asking: "\u{F01D8}",
    verdictOk: "\u{F05E1}", verdictCheck: "\u{F05D6}", verdictBad: "\u{F0029}",
    block: "\u{F073A}", unblock: "\u{F0FC7}", pause: "\u{F03E6}", resume: "\u{F040D}",
    docker: "\u{F0868}"
  })

  Commons.Translations { id: strings; directory: Qt.resolvedUrl("i18n") }

  function tr(key) { return strings.t(key) }
  function trn(key, count) { return strings.tn(key, count).arg(Commons.I18n.formatNumber(count)) }
  function num(value) { return Commons.I18n.formatNumber(value, 0) }

  readonly property color fg: root.bar ? root.bar.foreground : Commons.Color.popups.text
  readonly property string ff: root.bar ? root.bar.fontFamily : Style.font.family

  // ---- What the service last told us

  property bool online: false
  property bool reachedOnce: false
  property var summary: ({})
  property var views: ({})
  property int requestSeq: 0

  readonly property bool daemonConnected: root.online && !!root.summary.connected
  readonly property int newCount: root.summary.newCount || 0
  readonly property int badCount: root.summary.badCount || 0
  readonly property int learningLeft: root.summary.learning || 0
  readonly property bool learning: root.daemonConnected && root.learningLeft > 0
  readonly property string level: !root.daemonConnected ? "off"
    : root.badCount > 0 ? "bad"
    : root.newCount > 0 ? "new"
    : root.learning ? "learning" : "ok"
  readonly property int flagged: root.badCount + root.newCount

  // ---- Panel state

  // ---- Questions: a held program waits for a card on screen (QuestionCard.qml)

  property bool acceptsUnderFullscreen: true   // the bar tells us when a fullscreen window covers it
  readonly property var questions: root.summary.questions || []
  readonly property var barScreen: root.QsWindow.window ? root.QsWindow.window.screen : null
  readonly property bool onFocusedScreen: !root.barScreen || !Hyprland.focusedMonitor
    || Hyprland.focusedMonitor.name === root.barScreen.name
  // Never over a fullscreen window: the backend asks nothing while no widget can show a card.
  readonly property bool canAsk: root.online && !root.underFullscreen && root.onFocusedScreen
  onCanAskChanged: root.send("popups", { ready: root.canAsk })
  readonly property int cardTop: (root.bar && root.bar.position === "top" && !root.bar.barHidden ? root.barSize : 0)
    + Style.gapsOut * 2

  function answerQuestion(id, choice) { root.send("answer", { question: id, choice: choice }) }
  function keepQuestion(id) { root.send("keep", { question: id }) }
  function setAskMode(mode) { root.send("ask_mode", { mode: mode }) }
  function setQuiet(minutes) { root.send("quiet", { minutes: minutes }) }

  LazyLoader {
    active: root.canAsk && root.questions.length > 0
    QuestionCard { app: root }
  }

  // ---- Panel state

  property bool popupOpen: false
  property string tab: "activity"
  readonly property var tabs: ["activity", "new", "listening", "blocked"]
  property var expanded: ({})
  property real now: Date.now() / 1000

  // "3 min ago" stays true while the panel is open.
  Timer {
    interval: 20000
    repeat: true
    running: root.popupOpen
    triggeredOnStart: true
    onTriggered: root.now = Date.now() / 1000
  }

  // The service sends a tab's rows only while that tab is on screen.
  readonly property string watchWanted: root.popupOpen ? root.tab : ""
  onWatchWantedChanged: root.send("watch", { tab: root.watchWanted || null })

  function toggleExpanded(id) {
    var next = Object.assign({}, root.expanded)
    next[id] = !next[id]
    root.expanded = next
  }

  function cycleTab(step) {
    var i = root.tabs.indexOf(root.tab)
    root.tab = root.tabs[(i + (step > 0 ? 1 : root.tabs.length - 1)) % root.tabs.length]
  }

  function ago(ts) {
    var s = Math.max(0, Math.floor(root.now - ts))
    if (s < 60) return root.tr("ago.now")
    if (s < 3600) return root.trn("ago.min", Math.floor(s / 60))
    if (s < 86400) return root.trn("ago.hour", Math.floor(s / 3600))
    return root.trn("ago.day", Math.floor(s / 86400))
  }

  // Where a program lives: its path (for a container's program the image too), and why it
  // started without a card, if it did.
  function where(m) {
    if (!m) return ""
    var parts = []
    if (m.container) parts.push(root.glyphs.docker + " " + (m.image || m.container))
    if (m.path) parts.push(m.path)
    if (m.approved === "signed") parts.push(root.tr("where.signed"))
    else if (m.approved === "folder") parts.push(root.tr("where.folder"))
    return parts.join("  ·  ")
  }

  function span(seconds) {
    if (seconds >= 129600) return root.trn("span.day", Math.round(seconds / 86400))
    if (seconds >= 3600) return root.trn("span.hour", Math.round(seconds / 3600))
    return root.trn("span.min", Math.max(1, Math.ceil(seconds / 60)))
  }

  // ---- The connection

  function send(cmd, args) {
    if (!sock.connected) return
    var msg = Object.assign({}, args || {})
    msg.cmd = cmd
    msg.id = ++root.requestSeq
    sock.write(JSON.stringify(msg) + "\n")
    sock.flush()
  }

  // Claude: a one-line verdict shown under the row, or a chat in a terminal.
  function askClaude(appId, dest) { root.send("ask", { app: appId, dest: dest }) }
  function chatClaude(appId, dest) {
    root.send("chat", { app: appId, dest: dest })
    root.close()
  }

  // Blocking: one app and destination at a time, and the kill switch for all of them.
  function blockDest(appId, dest) { root.send("block", { app: appId, dest: dest }) }
  function unblock(blockId) { root.send("unblock", { block: blockId }) }
  function pauseBlocks(paused) { root.send(paused ? "pause_blocks" : "resume_blocks", {}) }
  function setFeeds(on) { root.send("feeds", { on: on }) }

  function handleLine(line) {
    var msg
    try { msg = JSON.parse(line) } catch (e) { return }
    if (!msg || typeof msg !== "object") return
    if (msg.event === "summary") {
      root.summary = msg
    } else if (msg.event === "view" && root.tabs.indexOf(msg.tab) >= 0) {
      var next = Object.assign({}, root.views)
      next[msg.tab] = msg
      root.views = next
    }
  }

  Socket {
    id: sock
    path: root.socketPath
    parser: SplitParser { onRead: function(data) { root.handleLine(data) } }
    onConnectionStateChanged: {
      if (connected) {
        root.online = true
        root.reachedOnce = true
        reconnect.attempts = 0
        write(JSON.stringify({ id: 0, cmd: "subscribe" }) + "\n")
        flush()
        if (root.watchWanted) root.send("watch", { tab: root.watchWanted })
        root.send("popups", { ready: root.canAsk })
      } else {
        root.online = false
        reconnect.restart()
      }
    }
    onError: function(error) {
      root.online = false
      if (!reconnect.running) reconnect.restart()
    }
  }

  // Connect at start; after a few misses, ask systemd to start the service,
  // and keep trying with a growing pause.
  Timer {
    id: reconnect
    property int attempts: 0
    interval: Math.min(10000, 500 * Math.pow(2, Math.min(attempts, 5)))
    running: true
    onTriggered: {
      if (sock.connected) return
      attempts++
      if (attempts === 3) Quickshell.execDetached(["systemctl", "--user", "start", "omarchy-netwatch.service"])
      sock.connected = true
    }
  }

  // ---- Panel contract (shell summon/hide, KeyboardPanel's owner)

  readonly property bool opened: root.popupOpen
  function open() { root.popupOpen = true }
  function close() { root.popupOpen = false }
  function toggle() { if (root.popupOpen) root.close(); else root.open() }

  ShellIpc {
    target: "io.github.yassinesawahi.netwatch"

    function toggle(): void { root.toggle() }
    function open(): void { root.open() }
    function close(): void { root.close() }
    function pauseBlocking(): void { root.pauseBlocks(true) }
    function resumeBlocking(): void { root.pauseBlocks(false) }
  }

  // ---- The bar

  readonly property string glyph: root.level === "off" ? root.glyphs.off
    : root.level === "bad" ? root.glyphs.bad
    : root.level === "new" ? root.glyphs.alert
    : root.level === "learning" ? root.glyphs.learning
    : root.glyphs.ok
  readonly property color glyphColor: root.level === "bad" ? Commons.Color.urgent
    : root.level === "new" ? Commons.Color.warning
    : button.foreground

  readonly property string tooltipLabel: {
    if (!root.online) return root.tr("tooltip.offline")
    if (!root.daemonConnected) return root.tr("tooltip.disconnected")
    var lines = [root.tr("title")]
    if (root.badCount > 0) lines.push(root.trn("tooltip.bad", root.badCount))
    if (root.newCount > 0) lines.push(root.trn("tooltip.new", root.newCount))
    if (root.learning) lines.push(root.tr("tooltip.learning").arg(root.span(root.learningLeft)))
    if (root.summary.blocksPaused) lines.push(root.tr("tooltip.paused"))
    lines.push(root.trn("tooltip.apps", root.summary.apps || 0))
    lines.push(root.tr("tooltip.hint"))
    return lines.join("\n")
  }

  implicitWidth: button.implicitWidth
  implicitHeight: button.implicitHeight

  WidgetButton {
    id: button
    anchors.fill: parent
    bar: root.bar
    labelVisible: false
    hasVisualContent: true
    tooltipText: root.tooltipLabel
    fixedWidth: root.vertical ? -1 : content.width + button.scaledHorizontalMargin * 2
    fixedHeight: root.vertical ? Style.bar.iconSlot : -1

    onPressed: function(mouseButton) { root.toggle() }

    Row {
      id: content
      anchors.centerIn: parent
      spacing: Style.space(3)

      OpticalGlyph {
        anchors.verticalCenter: parent.verticalCenter
        width: Style.bar.iconCanvas
        height: Style.bar.iconCanvas
        text: root.glyph
        fontFamily: button.fontFamily
        fontSize: Style.bar.iconFont
        color: root.glyphColor
        opacity: root.level === "off" ? 0.45 : 1
      }

      Text {
        visible: root.flagged > 0 && !root.vertical
        anchors.verticalCenter: parent.verticalCenter
        textFormat: Text.PlainText
        text: root.num(root.flagged)
        color: root.glyphColor
        font.family: button.fontFamily
        font.pixelSize: Style.font.bodySmall
        font.features: { "tnum": 1 }
      }
    }
  }

  KeyboardPanel {
    id: popup
    anchorItem: button
    owner: root
    bar: root.bar
    open: root.popupOpen
    focusTarget: keys
    contentWidth: popup.fittedContentWidth(Style.space(520))
    contentHeight: popup.fittedContentHeight(page.implicitHeight, Style.space(720))

    PanelKeyCatcher {
      id: keys
      anchors.fill: parent
      onCloseRequested: root.close()
      onMoveRequested: function(dx, dy) {
        if (dx !== 0) root.cycleTab(dx)
        else if (tabLoader.item && tabLoader.item.scroll) tabLoader.item.scroll(dy)
      }

      Column {
        id: page
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: parent.top
        spacing: Style.space(12)

        PanelHero {
          width: parent.width
          title: root.tr("title")
          meta: !root.online ? root.tr("hero.offline")
            : !root.daemonConnected ? root.tr("hero.disconnected")
            : root.learning ? root.tr("hero.learning").arg(root.span(root.learningLeft))
            : root.trn("hero.apps", root.summary.apps || 0)
          detail: root.learning ? root.trn("hero.apps", root.summary.apps || 0) : ""
          foreground: root.fg
          fontFamily: root.ff
          iconComponent: Component {
            PlainText {
              text: root.glyph
              foreground: root.level === "bad" ? Commons.Color.urgent
                : root.level === "new" ? Commons.Color.warning : root.fg
              opacity: root.level === "off" ? 0.45 : 1
              font.family: root.ff
              font.pixelSize: Style.font.display
              elide: Text.ElideNone
            }
          }
        }

        ButtonGroup {
          value: root.tab
          foreground: root.fg
          fontFamily: root.ff
          fontSize: Style.font.bodySmall
          options: [
            { value: "activity", label: root.tr("tab.activity") },
            { value: "new", label: root.tr("tab.new") + (root.flagged > 0 ? " " + root.num(root.flagged) : "") },
            { value: "listening", label: root.tr("tab.listening") },
            { value: "blocked", label: root.tr("tab.blocked") + (root.summary.blocks > 0 ? " " + root.num(root.summary.blocks) : "") }
          ]
          onChanged: function(value) { root.tab = value }
        }

        Loader {
          id: tabLoader
          width: parent.width
          sourceComponent: root.tab === "new" ? newTab
            : root.tab === "listening" ? listeningTab
            : root.tab === "blocked" ? blockedTab
            : activityTab
        }
      }
    }
  }

  Component { id: activityTab; ActivityTab { app: root } }
  Component { id: newTab; NewTab { app: root } }
  Component { id: listeningTab; ListeningTab { app: root } }
  Component { id: blockedTab; BlockedTab { app: root } }
}

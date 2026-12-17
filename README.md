# Connection Guard for Omarchy

Which app connects to where, in the Omarchy bar. A shield shows whether
anything needs a look; its panel lists what each app talked to in the last
15 minutes, places an app has never been before, what's listening for
connections, and what you've blocked. When a program goes online for the
first time, a card asks you about it while the program waits, and Claude can
tell you in one line what a connection probably is.

[OpenSnitch](https://github.com/evilsocket/opensnitch) does the watching and
the blocking. Connection Guard is its user interface, in place of OpenSnitch's own
window. Its plugin ID, service and files go by its working name, `netwatch`.

![Connection Guard: the panel's Activity tab, and two question cards](preview.png)

## What it does

- **The shield** turns yellow when something new turned up and red when an
  app went somewhere on a known-bad list. Hover for the counts, click for the
  panel.
- **Activity**: each app that went online in the last 15 minutes, where it
  went (host name, address and the network that owns it), how often, and
  when. Programs started by an interpreter are told apart by their script
  (`python3: backup.py`), and Docker containers are apps of their own
  (`billing-web-1: curl`, with the image).
- **New**: places an app has never connected to before, once Connection Guard has
  spent 3 days learning what's normal on your PC. Trust one place, trust an
  app to go anywhere, or mark everything seen. Untouched items count as normal
  after a week, except those that look wrong. What never leaves this PC
  (loopback, looking for devices nearby, Docker's published ports) isn't
  listed here, only in Activity.
- **Listening**: the ports programs on this PC wait on, and who can reach
  them according to ufw (only this PC, your network, your tailnet, everyone).
- **Blocked**: every block, how often it stopped something, and **Pause all**,
  a kill switch that lets everything through until you resume.
- **Block** on any connection stops that app from reaching that place, now
  and after a restart. A block on `python3` or `node` covers every script it
  runs, and the button says so. Some programs can never be blocked: the
  network itself (NetworkManager, the DNS resolver, Tailscale), the shell,
  OpenSnitch and Claude Code.
- **Question cards**: when a program goes online for the first time (talking
  to this PC alone doesn't count), or anything heads somewhere on a known-bad
  list, signed or trusted programs included, a card at the top of the screen
  asks: Allow, Block, Ask Claude, or Decide later. The program waits
  meanwhile; with no answer it's let through after 15 seconds and stays in the
  New tab. Cards never take the keyboard, and never appear over a fullscreen
  window.
- **It gets quieter over time**:
  - Programs from official, signature-checked Arch packages go online without
    a card. AUR builds and programs in your home folder still ask.
  - After you allow two programs from the same folder (say, two scripts in a
    project), new ones from there start without asking. Blocking anything
    from that folder takes the trust back. Wide folders (your home folder,
    `/usr/bin`, `~/.local/bin`) never get it.
  - Containers work the same way by image: after you allow two programs from
    one image, new containers of it start without asking. That includes
    general images such as `python:3.14`, whatever they run.
  - Once an app you allowed uses three unnamed servers of one network (a game,
    usually), more servers there don't show up as new.
  - **Quiet for 1 h** on any card holds the cards back for an hour; new
    things wait in the New tab.
  - Places on a known-bad list, and programs running from `/tmp`, Downloads
    or a deleted file, always ask.
- **Known-bad lists**: every connection is checked, on your PC, against
  Spamhaus DROP, Emerging Threats' compromised hosts and HaGeZi's threat
  feed; addresses are named after their network with iptoasn.com's table.
- **Ask Claude** (the sparkle button, needs [Claude Code](https://claude.com/claude-code)):
  a one-line verdict (OK, check, or bad) from a quick, tool-less `claude -p`.
  **Dig in** opens a terminal chat in plan mode, so nothing gets changed.

## Install

```bash
omarchy pkg add opensnitch
omarchy plugin add https://github.com/YassineSawahi/omarchy-netwatch --enable
~/.config/omarchy/plugins/io.github.yassinesawahi.netwatch/install.sh
```

`install.sh` asks for your password once, then:

1. Points OpenSnitch at Connection Guard (`backend/opensnitch_setup.py apply`, as
   root). In `/etc/opensnitchd/default-config.json`, the UI socket moves to
   Connection Guard's private folder in `/run/user/<you>/`, and `DefaultAction` is
   set to `allow`: anything no rule covers gets through, so nothing stalls
   while Connection Guard isn't running. OpenSnitch is enabled at boot and restarted.
   What it changes is noted, with the old values, in `netwatch-changes.json`
   there. Each file is also copied beside itself as `*.netwatch-orig` first.
2. If Docker is installed (or with `--docker`), adds two rules to
   `/etc/opensnitchd/system-fw.json` that hand new connections leaving Docker
   networks to OpenSnitch, and turns on `InterceptUnknown`, so containers show
   up. `--no-docker` leaves them out. Naming containers reads Docker's list of
   running containers (read-only), which needs you in the `docker` group.
3. Writes and starts `~/.config/systemd/user/omarchy-netwatch.service`.

For the first 3 days Connection Guard learns what's normal: no cards, nothing in the
New tab. **Start now** at the bottom of the New tab turns the cards on sooner.

OpenSnitch also ships its own window, `opensnitch-ui`. Don't run it alongside
Connection Guard.

### Dependencies

| Package | Used for |
|---------|----------|
| `opensnitch` | Seeing and blocking connections (pulls in `python-grpcio` and `python-protobuf`) |
| Claude Code | Ask Claude and Dig in (optional; any install that puts `claude` on PATH) |
| `docker` | Containers as their own apps (optional) |
| `ufw` | Who can reach listening ports (optional; part of Omarchy) |

The service uses `/usr/bin/python3` and its standard library, plus gRPC.

## Privacy

- **Nothing about your connections leaves your PC**, unless you press Ask
  Claude.
- **The lists** are downloaded whole from fixed HTTPS addresses: iptoasn.com
  weekly, Spamhaus, Emerging Threats and HaGeZi (on GitHub) daily. The
  footer of the New tab says when they were last updated and turns the
  downloads off; checks then keep using the last copies.
- **Ask Claude** sends Claude the facts about one connection: the app's name
  and path, the package it comes from, which user runs it, the destination's
  names and addresses, the ports, the network owner, when it was first seen,
  and what Connection Guard found odd. Never the program's arguments, which can hold
  passwords or tokens. For containers, only the last part of the image name,
  without the registry or account. 40 questions an hour at most.
- **Records** stay in `~/.local/state/io.github.yassinesawahi.netwatch/`
  (owner-only): which app went where and when, forgotten after 30 days
  unseen (apps after 90). Browsers, DNS resolvers and Tailscale go
  everywhere, so their destinations aren't stored at all.

## How it works

OpenSnitch's daemon (`opensnitchd`, root) sees each new connection through
eBPF and nftables, and reports to a UI over gRPC. `backend/netwatch.py` is
that UI: a gRPC server on a socket only you and root can reach. The bar
widget talks to it over a second socket, one JSON object per line.

- **Asks.** When no rule covers a connection, OpenSnitch asks the UI. The
  answer is always "allow, this once", except while a card is up: then the
  program gets a temporary rule that drops its packets for 60 seconds, so it
  retries quietly the way it would on a slow network. Answering lifts the
  hold. OpenSnitch removes it by itself if Connection Guard goes away.
- **Blocks** are OpenSnitch rules named `netwatch-block-<id>` (reject, so the
  app fails at once instead of hanging), matched by program path and
  destination: a site and its subdomains, a network, or an address. A
  container's block also matches its addresses and follows it when it's
  recreated. Connection Guard's database is the record: each time OpenSnitch
  connects, its `netwatch-block-*` rules are made to match.
- **Lists** are built into two small SQLite databases in a child process, so
  the service stays small (about 30 MB).
- A site block only matches when OpenSnitch saw the DNS answer. An app with
  its own DNS-over-HTTPS can slip past a site block, but not an address
  block.

From a script or a key binding:

```bash
omarchy-shell io.github.yassinesawahi.netwatch toggle
omarchy-shell io.github.yassinesawahi.netwatch pauseBlocking    # the kill switch
omarchy-shell io.github.yassinesawahi.netwatch resumeBlocking
~/.config/omarchy/plugins/io.github.yassinesawahi.netwatch/backend/netwatch status
```

## Files

| Path | What |
|------|------|
| `~/.local/state/io.github.yassinesawahi.netwatch/netwatch.db` | Apps, destinations, verdicts, blocks |
| `~/.local/state/io.github.yassinesawahi.netwatch/feeds/` | The downloaded lists and the databases built from them |
| `$XDG_RUNTIME_DIR/io.github.yassinesawahi.netwatch/` | The two sockets |
| `~/.config/systemd/user/omarchy-netwatch.service` | The service |
| `/etc/opensnitchd/rules/netwatch-*.json` | Blocks (and short-lived holds), kept by OpenSnitch |

## Tests

```bash
/usr/bin/python3 -B -I tests/test_netwatch.py
/usr/bin/python3 -B -I tests/test_setup.py
```

## Remove

```bash
~/.config/omarchy/plugins/io.github.yassinesawahi.netwatch/uninstall.sh         # OpenSnitch keeps running, without its changes
~/.config/omarchy/plugins/io.github.yassinesawahi.netwatch/uninstall.sh --stop  # and stop OpenSnitch too
omarchy plugin remove io.github.yassinesawahi.netwatch
```

`uninstall.sh` stops the service, undoes Connection Guard's own changes to
OpenSnitch and deletes its block rules:

- A setting goes back to its old value only if it still holds the one Connection
  Guard gave it. If you changed it since, yours stays.
- Only Connection Guard's two Docker rules leave the firewall file, and only if
  they weren't edited. Everything else in both files stays as you have it.

Anything it leaves alone is listed, along with a copy of the file from before
Connection Guard (`*.before-connection-guard`). Your records stay until you
delete `~/.local/state/io.github.yassinesawahi.netwatch`.

## License

MIT

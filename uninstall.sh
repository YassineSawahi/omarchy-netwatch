#!/bin/bash
# Undo install.sh: stop the service, undo what Connection Guard changed in
# OpenSnitch's settings and delete the block rules it made. What you changed in
# OpenSnitch since then stays, and it says so if one of its own changes can't be
# undone because of that. Connection Guard's records stay in
# ~/.local/state/io.github.yassinesawahi.netwatch until you delete them.
#
#   uninstall.sh            OpenSnitch keeps running, without Connection Guard's changes
#   uninstall.sh --stop     also stop OpenSnitch and don't start it at boot
set -euo pipefail

here=$(cd "$(dirname "$(readlink -f "$0")")" && pwd)
unit=omarchy-netwatch.service
stop=no
for arg in "$@"; do
  case $arg in
    --stop) stop=yes ;;
    *) echo "usage: $0 [--stop]" >&2; exit 2 ;;
  esac
done

systemctl --user disable --now "$unit" 2>/dev/null || true
rm -f "${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/$unit"
systemctl --user daemon-reload

run_root() {
  if [[ -t 0 ]]; then
    sudo "$@"
  else
    omarchy-shell -q omarchy.polkit expect "$*" "$reason" 2>/dev/null || true
    pkexec "$@"
  fi
}

reason="Connection Guard is undoing its changes to OpenSnitch"
run_root /usr/bin/python3 -I "$here/backend/opensnitch_setup.py" restore
if [[ $stop == yes ]]; then
  reason="Connection Guard is stopping OpenSnitch"
  run_root systemctl disable --now opensnitchd.service
fi

echo "Connection Guard is off. Its records are in ${XDG_STATE_HOME:-$HOME/.local/state}/io.github.yassinesawahi.netwatch"

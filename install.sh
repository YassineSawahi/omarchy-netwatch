#!/bin/bash
# Set up Connection Guard: OpenSnitch reports to it, and its service runs with your session.
#
#   install.sh              containers included if Docker is installed
#   install.sh --docker     include Docker containers
#   install.sh --no-docker  leave them out
#
# Asks for your password once, to change /etc/opensnitchd (see backend/opensnitch_setup.py).
set -euo pipefail

here=$(cd "$(dirname "$(readlink -f "$0")")" && pwd)
unit=omarchy-netwatch.service

docker=auto
for arg in "$@"; do
  case $arg in
    --docker) docker=yes ;;
    --no-docker) docker=no ;;
    *) echo "usage: $0 [--docker|--no-docker]" >&2; exit 2 ;;
  esac
done
if [[ $docker == auto ]]; then
  if command -v docker >/dev/null; then docker=yes; else docker=no; fi
fi

missing=()
[[ -x /usr/bin/opensnitchd ]] || missing+=(opensnitch)
/usr/bin/python3 -c 'import grpc, google.protobuf' 2>/dev/null || missing+=(python-grpcio python-protobuf)
if ((${#missing[@]})); then
  echo "Install these first, then run this again:  omarchy pkg add ${missing[*]}" >&2
  exit 1
fi

# 1. OpenSnitch reports to Connection Guard (root)
cmd=(/usr/bin/python3 -I "$here/backend/opensnitch_setup.py" apply)
[[ $docker == yes ]] && cmd+=(--docker)
if [[ -t 0 ]]; then
  sudo "${cmd[@]}"
else
  omarchy-shell -q omarchy.polkit expect "${cmd[*]}" "Connection Guard needs OpenSnitch to report connections to it" 2>/dev/null || true
  pkexec "${cmd[@]}"
fi

# 2. The service, started with your session
mkdir -p "${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
cat >"${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/$unit" <<EOF
[Unit]
Description=Connection Guard: which app connects where (OpenSnitch UI for the Omarchy bar)
After=graphical-session.target

[Service]
Type=simple
ExecStart="$here/backend/netwatch" serve
Restart=on-failure
RestartSec=3
UMask=0077
NoNewPrivileges=yes
MemoryHigh=150M
MemoryMax=250M

[Install]
WantedBy=default.target
EOF
systemctl --user daemon-reload
systemctl --user enable "$unit"
systemctl --user restart "$unit"

echo "Connection Guard is running. Open the shield in the bar; the first 3 days it learns what's normal here."
if [[ $docker == yes ]] && ! id -nG | grep -qw docker; then
  echo "Note: to name containers, Connection Guard reads Docker's list; that needs you in the docker group." >&2
fi

#!/usr/bin/env python3
"""Make Connection Guard OpenSnitch's UI, or put OpenSnitch back as it was.

Runs as root, through pkexec or sudo (install.sh and uninstall.sh call it):

    opensnitch_setup.py apply [--docker]   point opensnitchd at Connection Guard
    opensnitch_setup.py restore            undo everything apply did

apply touches only /etc/opensnitchd:
  - default-config.json: the UI socket moves to Connection Guard's private folder,
    /run/user/<you>/io.github.yassinesawahi.netwatch/osui.sock, and anything
    no rule covers is allowed (DefaultAction allow), so nothing stalls while
    Connection Guard isn't running. With --docker, InterceptUnknown is turned on.
  - system-fw.json, only with --docker: two forward-chain rules hand new
    connections leaving Docker networks to OpenSnitch, so containers show up.
  - opensnitchd is enabled at boot and restarted.
The first time, each file is copied beside itself as *.netwatch-orig.

restore puts those copies back, deletes the rules Connection Guard made (blocks and
temporary holds, rules/netwatch-*.json) and restarts opensnitchd.
"""

import json
import os
import pwd
import subprocess
import sys
import tempfile

APP_ID = "io.github.yassinesawahi.netwatch"
ETC = "/etc/opensnitchd"
CONFIG = os.path.join(ETC, "default-config.json")
FIREWALL = os.path.join(ETC, "system-fw.json")
RULES = os.path.join(ETC, "rules")
ORIG = ".netwatch-orig"
MARK = "netwatch: "


def caller_uid():
    """The account that asked: pkexec and sudo both say who it was."""
    for name in ("PKEXEC_UID", "SUDO_UID"):
        raw = os.environ.get(name, "")
        if raw.isdigit():
            uid = int(raw)
            if uid == 0:
                break
            pwd.getpwuid(uid)   # a real account, or KeyError
            return uid
    sys.exit("Run this as yourself through pkexec or sudo, not as root directly.")


def read(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def write(path, data):
    """Write whole, then swap in: opensnitchd watches these files and must never see half of one."""
    mode = os.stat(path).st_mode & 0o777 if os.path.exists(path) else 0o644
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".netwatch-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=4)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def keep_original(path):
    backup = path + ORIG
    if os.path.exists(path) and not os.path.exists(backup):
        with open(path, "rb") as src, open(backup, "wb") as dst:
            dst.write(src.read())
        os.chmod(backup, os.stat(path).st_mode & 0o777)


def docker_rule(description, interface):
    def match(name, key, op=""):
        return {"Statement": {"Op": op, "Name": name, "Values": [{"Key": key, "Value": ""}]}}
    return {
        "Enabled": True,
        "Position": "0",
        "Description": MARK + description,
        "Parameters": "",
        "Expressions": [
            match("iifname", interface),
            match("oifname", "br-*", "!="),
            match("oifname", "docker0", "!="),
            {"Statement": {"Op": "", "Name": "ct", "Values": [{"Key": "state", "Value": "new"}]}},
        ],
        "Target": "queue",
        "TargetParameters": "num 0",
    }


DOCKER_RULES = (
    docker_rule("new connections leaving Docker networks go past OpenSnitch", "br-*"),
    docker_rule("new connections leaving Docker's default network go past OpenSnitch", "docker0"),
)


def forward_chain(fw):
    for system_rule in fw.get("SystemRules") or []:
        for chain in system_rule.get("Chains") or []:
            if (chain.get("Table"), chain.get("Hook"), chain.get("Family")) == ("filter", "forward", "inet"):
                return chain
    return None


def set_docker_rules(fw, on):
    chain = forward_chain(fw)
    if chain is None:
        if on:
            sys.exit("%s has no inet filter forward chain; containers can't be added." % FIREWALL)
        return False
    rules = [r for r in chain.get("Rules") or [] if not str(r.get("Description", "")).startswith(MARK)]
    if on:
        rules = list(DOCKER_RULES) + rules
    changed = rules != (chain.get("Rules") or [])
    chain["Rules"] = rules
    return changed


def systemctl(*args):
    subprocess.run(["systemctl", *args], check=True)


def apply(docker):
    uid = caller_uid()
    if not os.path.exists(CONFIG):
        sys.exit("%s is missing: install OpenSnitch first (omarchy pkg add opensnitch)." % CONFIG)
    keep_original(CONFIG)
    config = read(CONFIG)
    config.setdefault("Server", {})["Address"] = "unix:///run/user/%d/%s/osui.sock" % (uid, APP_ID)
    config["DefaultAction"] = "allow"
    if docker:
        config["InterceptUnknown"] = True
    write(CONFIG, config)
    if os.path.exists(FIREWALL):
        keep_original(FIREWALL)
        fw = read(FIREWALL)
        if set_docker_rules(fw, docker):
            write(FIREWALL, fw)
    elif docker:
        sys.exit("%s is missing; containers can't be added." % FIREWALL)
    systemctl("enable", "opensnitchd.service")
    systemctl("restart", "opensnitchd.service")   # a reload can miss a firewall change
    print("OpenSnitch now reports to Connection Guard%s." % (", containers included" if docker else ""))


def restore():
    caller_uid()
    for path in (CONFIG, FIREWALL):
        backup = path + ORIG
        if os.path.exists(backup):
            os.replace(backup, path)
        elif path == FIREWALL and os.path.exists(path):
            fw = read(path)
            if set_docker_rules(fw, False):
                write(path, fw)
    if os.path.isdir(RULES):
        for name in os.listdir(RULES):
            if name.startswith("netwatch-") and name.endswith(".json"):
                os.unlink(os.path.join(RULES, name))
    if subprocess.run(["systemctl", "is-active", "--quiet", "opensnitchd.service"]).returncode == 0:
        systemctl("restart", "opensnitchd.service")
    print("OpenSnitch is back to its own settings; Connection Guard's rules are gone.")


def main(argv):
    if os.geteuid() != 0:
        sys.exit("This needs root: run it through pkexec or sudo.")
    if argv[:1] == ["apply"] and set(argv[1:]) <= {"--docker"}:
        apply("--docker" in argv[1:])
    elif argv == ["restore"]:
        restore()
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])

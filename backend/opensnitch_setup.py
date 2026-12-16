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
Each setting it changes is noted with its old and new value in
netwatch-changes.json, and the first time each file is also copied beside itself
as *.netwatch-orig, for you to look at.

restore undoes those changes and nothing else, then restarts opensnitchd:
  - a setting goes back only if it still holds the value Connection Guard gave it;
  - the two forward-chain rules go, unless one was edited since;
  - Connection Guard's own rules (rules/netwatch-block-<n>.json and
    rules/netwatch-hold-<n>.json) are deleted.
Whatever you changed since stays as it is, and restore says so. The copies are
never put back over the files.
"""

import json
import os
import pwd
import re
import subprocess
import sys
import tempfile

APP_ID = "io.github.yassinesawahi.netwatch"
ETC = "/etc/opensnitchd"
CONFIG = os.path.join(ETC, "default-config.json")
FIREWALL = os.path.join(ETC, "system-fw.json")
RULES = os.path.join(ETC, "rules")
CHANGES = os.path.join(ETC, "netwatch-changes.json")
ORIG = ".netwatch-orig"
KEPT = ".before-connection-guard"
MARK = "netwatch: "
OUR_RULE_FILE = re.compile(r"netwatch-(block|hold)-\d+\.json")
MISSING = object()   # a setting that isn't in the file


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
        try:
            data = json.load(f)
        except ValueError as error:
            sys.exit("%s can't be read (%s); nothing was changed." % (path, error))
    if not isinstance(data, dict):
        sys.exit("%s isn't what OpenSnitch writes; nothing was changed." % path)
    return data


def write(path, data):
    """Write whole, then swap in: opensnitchd watches these files and must never see half of one."""
    mode = os.stat(path).st_mode & 0o777 if os.path.exists(path) else 0o644
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".netwatch-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=4, ensure_ascii=False)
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


def is_marked(rule):
    return isinstance(rule, dict) and str(rule.get("Description") or "").startswith(MARK)


def as_made(rule):
    """One of our firewall rules, matching what we wrote. OpenSnitch may add fields (UUID) or
    renumber it, and one you only switched off is still ours."""
    def what(r):
        return [r.get(k) or "" for k in ("Description", "Parameters", "Expressions", "Target", "TargetParameters")]
    return any(what(rule) == what(made) for made in DOCKER_RULES)


def set_docker_rules(fw, on):
    """Add our forward-chain rules, or take them out. One that was edited stays as it is.
    -> (changed, descriptions of the edited ones)"""
    chain = forward_chain(fw)
    if chain is None:
        if on:
            sys.exit("%s has no inet filter forward chain; containers can't be added." % FIREWALL)
        return False, []
    before = chain.get("Rules") or []
    edited = [r for r in before if is_marked(r) and not as_made(r)]
    if on:
        there = {r["Description"] for r in before if is_marked(r)}
        rules = [r for r in DOCKER_RULES if r["Description"] not in there] + before
    else:
        rules = [r for r in before if not is_marked(r) or r in edited]
    if rules == before:
        return False, [r["Description"] for r in edited]
    chain["Rules"] = rules
    return True, [r["Description"] for r in edited]


def get(config, name):
    for part in name.split("."):
        if not isinstance(config, dict) or part not in config:
            return MISSING
        config = config[part]
    return config


def put(config, name, value):
    *parents, last = name.split(".")
    for part in parents:
        if not isinstance(config.get(part), dict):
            config[part] = {}
        config = config[part]
    if value is MISSING:
        config.pop(last, None)
    else:
        config[last] = value


def shown(value):
    return "not set" if value is MISSING else json.dumps(value)


def our_address(uid):
    return "unix:///run/user/%d/%s/osui.sock" % (uid, APP_ID)


def recorded(config, fw, uid):
    """The settings we changed: {name: {"set": ours, "was": before}}. No "was": it wasn't there
    before. No "set": it did change, but who changed it isn't known."""
    if os.path.exists(CHANGES):
        settings = read(CHANGES).get("settings")
        if not isinstance(settings, dict) or not all(isinstance(e, dict) for e in settings.values()):
            sys.exit("%s isn't what Connection Guard writes; nothing was changed." % CHANGES)
        return settings
    if not os.path.exists(CONFIG + ORIG):
        return {}
    # Version 1.0.0 kept a copy of the file, not a list of changes.
    before = read(CONFIG + ORIG)
    chain = (forward_chain(fw) if fw else None) or {}
    ours = {"Server.Address": our_address(uid), "DefaultAction": "allow"}
    if any(is_marked(r) for r in chain.get("Rules") or []):
        ours["InterceptUnknown"] = True
    changes = {}
    for name in ("Server.Address", "DefaultAction", "InterceptUnknown"):
        was, now = get(before, name), get(config, name)
        if name in ours and was != ours[name]:
            changes[name] = entry(was, ours[name])
        elif name not in ours and was != now:
            changes[name] = entry(was)
    return changes


def entry(was, ours=MISSING):
    out = {}
    if ours is not MISSING:
        out["set"] = ours
    if was is not MISSING:
        out["was"] = was
    return out


def change(config, changes, name, value):
    """Set one setting and note it. What it was before us stays noted through later runs."""
    now, old = get(config, name), changes.get(name)
    if old is not None and now == old.get("set", now):
        if "set" in old:
            old["set"] = value
    elif now == value:
        changes.pop(name, None)   # you have it that way yourself: not ours to undo
    else:
        changes[name] = entry(now, value)
    put(config, name, value)


def undo(config, changes, name):
    """Put one setting back if it still holds our value. -> why it was left alone, or "" """
    noted = changes.pop(name, None)
    if noted is None:
        return ""
    now, was = get(config, name), noted.get("was", MISSING)
    if now == was:
        return ""
    if "set" not in noted:
        return "%s is %s and was %s before; it isn't known who changed it" % (name, shown(now), shown(was))
    if now != noted["set"]:
        return "%s was changed to %s since; it was %s before Connection Guard" % (name, shown(now), shown(was))
    put(config, name, was)
    return ""


def systemctl(*args):
    subprocess.run(["systemctl", *args], check=True)


def apply(docker):
    uid = caller_uid()
    if not os.path.exists(CONFIG):
        sys.exit("%s is missing: install OpenSnitch first (omarchy pkg add opensnitch)." % CONFIG)
    if docker and not os.path.exists(FIREWALL):
        sys.exit("%s is missing; containers can't be added." % FIREWALL)
    config = read(CONFIG)
    fw = read(FIREWALL) if os.path.exists(FIREWALL) else None
    changes = recorded(config, fw, uid)
    left = []
    change(config, changes, "Server.Address", our_address(uid))
    change(config, changes, "DefaultAction", "allow")
    if docker:
        change(config, changes, "InterceptUnknown", True)
    else:
        left.append(undo(config, changes, "InterceptUnknown"))
    fw_changed, edited = set_docker_rules(fw, docker) if fw else (False, [])
    keep_original(CONFIG)
    write(CHANGES, {"note": "What Connection Guard changed in default-config.json; uninstall.sh undoes it.",
                    "settings": changes})   # first: the old values must not get lost
    write(CONFIG, config)
    if fw_changed:
        keep_original(FIREWALL)
        write(FIREWALL, fw)
    systemctl("enable", "opensnitchd.service")
    systemctl("restart", "opensnitchd.service")   # a reload can miss a firewall change
    print("OpenSnitch now reports to Connection Guard%s." % (", containers included" if docker else ""))
    report(left, edited)


def report(left, edited):
    """Say what was left alone. -> whether anything was"""
    lines = ["%s: %s." % (CONFIG, why) for why in left if why]
    lines += ['%s: the rule "%s" was edited since.' % (FIREWALL, description) for description in edited]
    if lines:
        print("Left as it is, for you to decide:")
        for line in lines:
            print("  - " + line)
    return bool(lines)


def restore():
    uid = caller_uid()
    config = read(CONFIG) if os.path.exists(CONFIG) else None
    fw = read(FIREWALL) if os.path.exists(FIREWALL) else None
    left, edited = [], []
    if config is not None:
        changes = recorded(config, fw, uid)
        before = json.dumps(config)
        left = [undo(config, changes, name) for name in list(changes)]
        if json.dumps(config) != before:
            write(CONFIG, config)
    if fw is not None:
        fw_changed, edited = set_docker_rules(fw, False)
        if fw_changed:
            write(FIREWALL, fw)
    if os.path.isdir(RULES):
        for name in os.listdir(RULES):
            if OUR_RULE_FILE.fullmatch(name):
                os.unlink(os.path.join(RULES, name))
    if os.path.exists(CHANGES):
        os.unlink(CHANGES)
    if subprocess.run(["systemctl", "is-active", "--quiet", "opensnitchd.service"]).returncode == 0:
        systemctl("restart", "opensnitchd.service")
    print("Connection Guard's changes to OpenSnitch are undone and its rules are gone.")
    conflicts = report(left, edited)
    for path in (CONFIG, FIREWALL):
        if not os.path.exists(path + ORIG):
            continue
        if conflicts:
            os.replace(path + ORIG, path + KEPT)   # renamed: a later install starts from today's file
            print("    Before Connection Guard it was: %s" % (path + KEPT))
        else:
            os.unlink(path + ORIG)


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

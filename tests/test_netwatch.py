#!/usr/bin/env python3
"""Tests for backend/netwatch.py. Run: /usr/bin/python3 -I tests/test_netwatch.py"""

import asyncio
import importlib.util
import json
import os
import re
import sqlite3
import tempfile
import time
import types
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("netwatch", os.path.join(HERE, "..", "backend", "netwatch.py"))
nw = importlib.util.module_from_spec(spec)
spec.loader.exec_module(nw)


def conn(path="/usr/bin/curl", host="example.com", ip="203.0.113.9", port=443, proto="tcp", args=None, uid=1000,
         cwd=""):
    return types.SimpleNamespace(process_path=path, process_args=args or [path], user_id=uid, process_cwd=cwd,
                                 dst_host=host, dst_ip=ip, dst_port=port, protocol=proto, process_id=42, src_port=50000,
                                 src_ip="127.0.0.1")


class FakeWriter:
    def __init__(self):
        self.lines = []
        self.transport = types.SimpleNamespace(get_write_buffer_size=lambda: 0)

    def is_closing(self):
        return False

    def write(self, data):
        self.lines.append(data.decode())

    def close(self):
        pass


class Text(unittest.TestCase):
    def test_markup_shaped_host_is_dropped(self):
        self.assertEqual(nw.clean_host('<img src="https://example.invalid/t">'), "")
        self.assertEqual(nw.clean_host("<b>evil</b>.com"), "")

    def test_host_is_normalised(self):
        self.assertEqual(nw.clean_host("API.Example.COM."), "api.example.com")
        self.assertEqual(nw.clean_host("203.0.113.9"), "")

    def test_control_characters_and_length(self):
        self.assertEqual(nw.clean("a\x1b[31mb\nc", 50), "a[31mbc")
        self.assertEqual(len(nw.clean("x" * 1000, 20)), 20)

    def test_notification_text_has_no_markup(self):
        text = nw.note_text('<a href="https://example.invalid">click</a> & more')
        for ch in '<>&"':
            self.assertNotIn(ch, text)


class Identity(unittest.TestCase):
    def test_versioned_binary_uses_its_folder(self):
        _key, name, anywhere = nw.identity("/home/u/.local/share/claude/versions/2.1.3", [])
        self.assertEqual(name, "Claude Code")
        self.assertFalse(anywhere)

    def test_browser_and_infrastructure_go_anywhere(self):
        self.assertEqual(nw.identity("/opt/google/chrome/chrome", [])[1:], ("Google Chrome", True))
        self.assertTrue(nw.identity("/usr/lib/systemd/systemd-resolved", [])[2])
        self.assertTrue(nw.identity("/usr/bin/tailscaled", [])[2])
        self.assertFalse(nw.identity("/usr/bin/curl", [])[2])

    def test_interpreters_are_split_by_script(self):
        a = nw.identity("/usr/bin/python3", ["python3", "-u", "/srv/sync.py", "--fast"])
        b = nw.identity("/usr/bin/python3", ["python3", "/srv/other.py"])
        self.assertEqual(a[1], "python3: sync.py")
        self.assertNotEqual(a[0], b[0])
        npm = nw.identity("/usr/bin/node", ["node", "/usr/bin/npm", "exec", "chrome-devtools-mcp@1.10.1"])
        self.assertEqual(npm[1], "node: npm chrome-devtools-mcp")
        self.assertEqual(nw.identity("/usr/bin/python3", ["python3", "-m", "http.server"])[1], "python3: http.server")

    def test_odd_locations(self):
        self.assertEqual(nw.odd_reason("/tmp/x/payload"), "tmp")
        self.assertEqual(nw.odd_reason("/dev/shm/a"), "tmp")
        self.assertEqual(nw.odd_reason("/tmp/.mount_abc/AppRun"), "")
        self.assertEqual(nw.odd_reason(os.path.join(nw.HOME, "Downloads", "tool")), "downloads")
        self.assertEqual(nw.odd_reason("/usr/bin/thing (deleted)"), "deleted")
        self.assertEqual(nw.odd_reason("/usr/bin/curl"), "")


class Destinations(unittest.TestCase):
    def test_domains_group_by_site(self):
        self.assertEqual(nw.dest_of("rr3---sn-x.googlevideo.com", "203.0.113.1"), "googlevideo.com")
        self.assertEqual(nw.dest_of("a.b.example.co.uk", ""), "example.co.uk")
        self.assertEqual(nw.dest_of("localhost", ""), "localhost")

    def test_addresses_group_by_block(self):
        self.assertEqual(nw.dest_of("", "203.0.113.77"), "203.0.113.0/24")
        self.assertEqual(nw.dest_of("", "2001:db8:1:2::5"), "2001:db8:1::/48")
        self.assertEqual(nw.dest_of("", "::1"), "this PC")
        self.assertEqual(nw.dest_of("", "100.101.1.2"), "100.101.1.2")
        self.assertEqual(nw.dest_of("", "garbage"), "garbage")


UFW = {"enabled": True, "readable": True, "rules": [
    {"proto": "tcp", "dport": "22", "dst": "0.0.0.0/0", "src": "0.0.0.0/0", "iface": "tailscale0", "comment": ""},
    {"proto": "tcp", "dport": "22", "dst": "0.0.0.0/0", "src": "192.168.1.0/24", "iface": "", "comment": ""},
    {"proto": "tcp", "dport": "8000:8010", "dst": "0.0.0.0/0", "src": "0.0.0.0/0", "iface": "", "comment": ""},
    {"proto": "udp", "dport": "5353", "dst": "any", "src": "builtin", "iface": "", "comment": ""},
]}


class Listening(unittest.TestCase):
    def test_reach(self):
        self.assertEqual(nw.classify("127.0.0.1", "", "tcp", 631, UFW, False), ("local", []))
        self.assertEqual(nw.classify("100.64.0.5", "tailscale0", "tcp", 8443, UFW, False), ("tailnet", []))
        self.assertEqual(nw.classify("172.17.0.1", "", "udp", 53, UFW, False), ("containers", []))
        self.assertEqual(nw.classify("0.0.0.0", "", "tcp", 22, UFW, False), ("limited", ["tailnet", "192.168.1.0/24"]))
        self.assertEqual(nw.classify("::", "", "tcp", 8005, UFW, False), ("open", ["anyone"]))
        self.assertEqual(nw.classify("*", "", "tcp", 9999, UFW, False), ("blocked", []))
        self.assertEqual(nw.classify("0.0.0.0", "", "udp", 5353, UFW, False)[0], "limited")
        self.assertEqual(nw.classify("0.0.0.0", "", "tcp", 9999, UFW, True)[0], "open")
        self.assertEqual(nw.classify("0.0.0.0", "", "tcp", 9999, dict(UFW, enabled=False), False)[0], "open")
        self.assertEqual(nw.classify("0.0.0.0", "", "tcp", 9999, dict(UFW, readable=False), False)[0], "network")

    def test_port_ranges(self):
        self.assertTrue(nw.port_matches("any", 1))
        self.assertTrue(nw.port_matches("1714:1764", 1716))
        self.assertTrue(nw.port_matches("80,443", 443))
        self.assertFalse(nw.port_matches("22", 23))

    def test_parse_ss(self):
        text = "\n".join([
            'tcp   LISTEN 0 128 0.0.0.0:22 0.0.0.0:* ino:1 sk:1 cgroup:/system.slice/sshd.service <->',
            'tcp   LISTEN 0 128 [::]:22 [::]:* ino:2 sk:2 cgroup:/system.slice/sshd.service <->',
            'tcp   LISTEN 0 4096 127.0.0.1:631 0.0.0.0:* users:(("cupsd",pid=7,fd=8)) ino:3 sk:3 cgroup:/x <->',
            'udp   UNCONN 0 0 100.64.0.5%tailscale0:8443 0.0.0.0:* ino:4 sk:4 <->',
            'garbage line',
        ])
        items = nw.parse_listening(text, UFW)
        ssh = [i for i in items if i["port"] == 22][0]
        self.assertEqual(ssh["name"], "sshd")
        self.assertEqual(ssh["addresses"], ["0.0.0.0", "::"])
        self.assertEqual(ssh["exposure"], "limited")
        self.assertEqual([i for i in items if i["port"] == 631][0]["exposure"], "local")
        self.assertEqual([i for i in items if i["port"] == 8443][0]["exposure"], "tailnet")
        self.assertEqual(items[0]["port"], 22)   # widest reach first


class Verdicts(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        nw.DB_PATH = os.path.join(self.tmp.name, "t.db")
        self.svc = nw.Netwatch(pb=None)

        async def silent(app, pair):
            return None
        self.svc.notify_bad = silent

    def tearDown(self):
        self.svc.db.close()
        self.tmp.cleanup()

    def after_learning(self):
        self.svc.first_event = time.time() - nw.LEARN_SECONDS - 60

    def test_learning_marks_everything_known(self):
        self.svc.record(time.time(), conn(), "allow")
        self.assertEqual(self.svc.summary()["newCount"], 0)
        self.assertTrue(self.svc.summary()["learningStarted"])

    def test_new_destination_after_learning(self):
        self.after_learning()
        self.svc.record(time.time(), conn(host="new.example.org"), "allow")
        s = self.svc.summary()
        self.assertEqual((s["newCount"], s["badCount"]), (1, 0))
        item = self.svc.view_new()["items"][0]
        self.assertEqual((item["dest"], item["level"]), ("example.org", "new"))
        self.assertTrue(self.svc.trust_pair(item["pair"]))
        self.assertEqual(self.svc.summary()["newCount"], 0)

    def test_odd_program_is_bad(self):
        self.after_learning()

        async def run():
            self.svc.record(time.time(), conn(path="/tmp/.x/updater", host="", ip="203.0.113.9", port=4444), "allow")
            await asyncio.sleep(0)
        asyncio.run(run())
        self.assertEqual(self.svc.summary()["badCount"], 1)
        item = self.svc.view_new()["items"][0]
        self.assertEqual((item["odd"], item["level"]), ("tmp", "bad"))

    def test_goes_anywhere_stores_no_destinations(self):
        self.after_learning()
        self.svc.record(time.time(), conn(path="/opt/google/chrome/chrome", host="private.example"), "allow")
        self.assertEqual(len(self.svc.pairs_by_id), 0)
        self.assertEqual(self.svc.summary()["newCount"], 0)
        self.assertEqual(self.svc.view_activity()["apps"][0]["dests"][0]["host"], "private.example")

    def test_markup_host_never_reaches_the_views(self):
        self.after_learning()
        self.svc.record(time.time(), conn(host='<img src="https://example.invalid/t">', ip="203.0.113.9"), "allow")
        dest = self.svc.view_activity()["apps"][0]["dests"][0]
        self.assertEqual(dest["host"], "")
        self.assertEqual(dest["dest"], "203.0.113.0/24")

    def test_trust_app_and_seen_all(self):
        self.after_learning()
        self.svc.record(time.time(), conn(host="a.example.org"), "allow")
        self.svc.record(time.time(), conn(path="/usr/bin/wget", host="b.example.net"), "allow")
        curl = self.svc.apps["/usr/bin/curl"]
        self.assertTrue(self.svc.set_trust_all(curl.id, True))
        self.assertEqual(self.svc.summary()["newCount"], 1)
        self.svc.seen_all()
        self.assertEqual(self.svc.summary()["newCount"], 0)
        self.assertEqual(self.svc.view_new()["items"][0]["level"], "seen")

    def test_state_survives_restart(self):
        self.after_learning()
        self.svc.record(time.time(), conn(host="x.example.org"), "allow")
        self.svc.flush()
        again = nw.Netwatch(pb=None)
        try:
            self.assertEqual(again.summary()["newCount"], 1)
        finally:
            again.db.close()

    def test_commands_reject_bad_ids(self):
        writer = FakeWriter()
        client = nw.Client(writer)
        self.svc.clients.add(client)

        async def run():
            await self.svc.handle(client, {"cmd": "trust_pair", "pair": True, "id": 1})
            await self.svc.handle(client, {"cmd": "trust_pair", "pair": "1", "id": 2})
            await self.svc.handle(client, {"cmd": "nope", "id": 3})
        asyncio.run(run())
        replies = [line for line in writer.lines if '"reply"' in line]
        self.assertEqual(len(replies), 3)
        self.assertTrue(all('"ok":false' in r for r in replies))


class AskHelpers(unittest.TestCase):
    def test_address_kind(self):
        self.assertEqual(nw.address_kind("100.64.0.2"), "tailnet (Tailscale)")
        self.assertEqual(nw.address_kind("fd7a:115c:a1e0::2"), "tailnet (Tailscale)")
        self.assertEqual(nw.address_kind("192.168.1.4"), "private network (home LAN, VPN or containers)")
        self.assertEqual(nw.address_kind("fe80::1%enp4s0"), "link-local (this network segment)")
        self.assertEqual(nw.address_kind("224.0.0.251"), "multicast (local network discovery)")
        self.assertEqual(nw.address_kind("127.0.0.1"), "this PC (loopback)")
        self.assertEqual(nw.address_kind("1.1.1.1"), "public internet")
        self.assertEqual(nw.address_kind("nonsense"), "unknown")

    def test_tidy_path(self):
        self.assertEqual(nw.tidy_path(nw.HOME + "/bin/x"), "~/bin/x")
        self.assertEqual(nw.tidy_path("/usr/bin/curl"), "/usr/bin/curl")
        self.assertEqual(nw.tidy_path(nw.HOME + "other/x"), nw.HOME + "other/x")

    def test_parse_answer(self):
        good = json.dumps({"is_error": False, "structured_output": {"level": "ok", "line": "GitHub's API.\x1b[2J"}})
        self.assertEqual(nw.parse_answer(good), ({"level": "ok", "line": "GitHub's API.[2J"}, ""))
        text = json.dumps({"is_error": False, "result": json.dumps({"level": "check", "line": "Unknown host."})})
        self.assertEqual(nw.parse_answer(text)[0]["level"], "check")
        self.assertEqual(nw.parse_answer(json.dumps({"is_error": True, "result": "Please run /login"})), (None, "auth"))
        self.assertEqual(nw.parse_answer(json.dumps({"is_error": True, "result": "Usage limit reached"})),
                         (None, "quota"))
        wrong = json.dumps({"structured_output": {"level": "fine", "line": "x"}})
        self.assertEqual(nw.parse_answer(wrong), (None, "failed"))
        self.assertEqual(nw.parse_answer(json.dumps({"structured_output": {"level": "ok", "line": "  "}})),
                         (None, "failed"))
        self.assertEqual(nw.parse_answer("not json"), (None, "failed"))
        long_line = json.dumps({"structured_output": {"level": "bad", "line": "y" * 5000}})
        self.assertEqual(len(nw.parse_answer(long_line)[0]["line"]), 200)


FAKE_CLAUDE = """#!/bin/sh
printf '%s\\n' "$@" > "$NW_TEST_DIR/argv"
cat > "$NW_TEST_DIR/stdin"
printf '{"is_error":false,"structured_output":{"level":"check","line":"Not a host I recognise."}}'
"""
FAKE_LAUNCHER = """#!/bin/sh
printf '%s\\n' "$@" > "$NW_TEST_DIR/launched"
pwd > "$NW_TEST_DIR/launched_in"
"""


class Asking(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = self.tmp.name
        self.saved = (nw.DB_PATH, nw.SCOPE, nw.ASK_DIR, nw.CHAT_DIR, os.environ.get("PATH"))
        nw.DB_PATH, nw.SCOPE, nw.ASK_DIR, nw.CHAT_DIR = os.path.join(root, "t.db"), [], root, root
        bindir = os.path.join(root, "bin")
        os.mkdir(bindir)
        for name, body in (("claude", FAKE_CLAUDE), ("omarchy-launch-tui", FAKE_LAUNCHER)):
            with open(os.path.join(bindir, name), "w") as f:
                f.write(body)
            os.chmod(os.path.join(bindir, name), 0o755)
        os.environ["PATH"] = bindir + ":" + os.environ.get("PATH", "/usr/bin")
        os.environ["NW_TEST_DIR"] = root
        self.svc = nw.Netwatch(pb=None)
        self.svc.first_event = time.time() - nw.LEARN_SECONDS - 60
        self.svc.record(time.time(), conn(host="odd.example.org", args=["curl", "--token=SECRET123"]), "allow")
        self.app = self.svc.apps["/usr/bin/curl"].id

    def tearDown(self):
        self.svc.db.close()
        nw.DB_PATH, nw.SCOPE, nw.ASK_DIR, nw.CHAT_DIR, path = self.saved
        os.environ["PATH"] = path
        self.tmp.cleanup()

    def read(self, name):
        with open(os.path.join(self.tmp.name, name)) as f:
            return f.read()

    def run_until_quiet(self, coro_fn):
        async def go():
            result = coro_fn()
            while self.svc.tasks:
                await asyncio.gather(*list(self.svc.tasks))
            return result
        return asyncio.run(go())

    def test_quick_verdict(self):
        self.assertTrue(self.run_until_quiet(lambda: self.svc.ask(self.app, "example.org")))
        verdict = self.svc.view_new()["items"][0]["verdict"]
        self.assertEqual((verdict["state"], verdict["level"]), ("done", "check"))
        argv = self.read("argv").split("\n")
        for flag in ("--tools", "--strict-mcp-config", "--no-session-persistence", "--json-schema"):
            self.assertIn(flag, argv)
        self.assertEqual(argv[argv.index("--tools") + 1], "")
        prompt = self.read("stdin")
        self.assertIn("odd.example.org", prompt)
        self.assertNotIn("SECRET123", prompt)
        again = nw.Netwatch(pb=None)   # kept across restarts for stored pairs
        try:
            self.assertEqual(again.verdicts[(self.app, "example.org")]["line"], "Not a host I recognise.")
        finally:
            again.db.close()

    def test_unknown_destination_is_refused(self):
        self.assertFalse(self.svc.ask(self.app, "never.example"))
        self.assertFalse(self.svc.ask(9999, "example.org"))
        self.assertFalse(self.svc.ask(self.app, ["example.org"]))

    def test_hourly_limit(self):
        now = time.time()
        self.svc.ask_times.extend([now] * nw.ASK_PER_HOUR)
        self.assertTrue(self.svc.ask(self.app, "example.org"))
        self.assertEqual(self.svc.verdicts[(self.app, "example.org")]["error"], "hourly")
        self.assertFalse(self.svc.tasks)

    def test_chat_opens_plan_mode(self):
        async def go():
            error = await self.svc.chat(self.app, "example.org")
            while self.svc.tasks:
                await asyncio.gather(*list(self.svc.tasks))
            return error
        self.assertEqual(asyncio.run(go()), "")
        argv = self.read("launched").split("\n")
        self.assertIn("plan", argv)
        self.assertEqual(argv[argv.index("--permission-mode") + 1], "plan")
        self.assertIn("odd.example.org", self.read("launched"))
        self.assertNotIn("SECRET123", self.read("launched"))
        self.assertEqual(self.read("launched_in").strip(), self.tmp.name)


PB = nw.load_proto()

# Which package owns a file, as pacman would answer: nothing, unless a test says so,
# so that no test depends on what this PC has installed.
PACKAGES = {}


async def _package_of(self, path):
    return PACKAGES.get(path, "")
nw.Netwatch.package_of = _package_of


class Rules(unittest.TestCase):
    def test_dest_operator(self):
        site = nw.dest_operator("example.org")
        self.assertEqual((site["type"], site["operand"]), ("regexp", "dest.host"))
        pattern = re.compile(site["data"])
        self.assertTrue(pattern.match("example.org") and pattern.match("api.example.org"))
        self.assertIsNone(pattern.match("badexample.org"))
        self.assertIsNone(pattern.match("example.org.evil.net"))
        self.assertEqual(nw.dest_operator("203.0.113.0/24"),
                         {"type": "network", "operand": "dest.network", "data": "203.0.113.0/24"})
        self.assertEqual(nw.dest_operator("2001:db8:1::/48")["operand"], "dest.network")
        self.assertEqual(nw.dest_operator("100.64.0.2"),
                         {"type": "simple", "operand": "dest.ip", "data": "100.64.0.2"})
        for dest in ("this PC", "localhost", "garbage name", "a\\b.com", ""):
            self.assertIsNone(nw.dest_operator(dest), dest)

    def test_block_rule(self):
        rule = nw.block_rule(PB, "netwatch-block-7", "/usr/bin/curl", "example.org", True, 123)
        self.assertEqual((rule.action, rule.duration, rule.enabled, rule.precedence), ("reject", "always", True, True))
        self.assertEqual((rule.operator.type, rule.operator.operand), ("list", "list"))
        self.assertEqual([(o.operand, o.data) for o in rule.operator.list][0], ("process.path", "/usr/bin/curl"))
        self.assertEqual(json.loads(rule.operator.data)[1]["operand"], "dest.host")
        same = nw.block_rule(PB, "netwatch-block-7", "/usr/bin/curl", "example.org", True, 999)
        self.assertEqual(nw.rule_signature(rule), nw.rule_signature(same))
        off = nw.block_rule(PB, "netwatch-block-7", "/usr/bin/curl", "example.org", False, 123)
        self.assertNotEqual(nw.rule_signature(rule), nw.rule_signature(off))


class Blocking(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.saved = nw.DB_PATH
        nw.DB_PATH = os.path.join(self.tmp.name, "t.db")
        self.svc = nw.Netwatch(PB)
        self.svc.first_event = time.time() - nw.LEARN_SECONDS - 60
        self.svc.record(time.time(), conn(host="api.example.org"), "allow")
        self.curl = self.svc.apps["/usr/bin/curl"].id

    def tearDown(self):
        self.svc.db.close()
        nw.DB_PATH = self.saved
        self.tmp.cleanup()

    def notes(self):
        out = []
        while not self.svc.notes.empty():
            out.append(self.svc.notes.get_nowait())
        return out

    def reply(self, note, code=0):
        async def go():
            self.svc.note_reply(PB.NotificationReply(id=note.id, code=code, data="nope"))
            while self.svc.tasks:
                await asyncio.gather(*list(self.svc.tasks))
        asyncio.run(go())

    def test_block_sends_a_deny_rule_and_shows_its_state(self):
        self.assertEqual(self.svc.block(self.curl, "example.org"), "")
        [note] = self.notes()
        self.assertEqual(note.type, PB.CHANGE_RULE)
        self.assertEqual(note.rules[0].name, "netwatch-block-1")
        self.assertEqual(self.svc.view_new()["items"][0]["block"], {"id": 1, "state": "pending"})
        self.assertTrue(self.svc.view_new()["items"][0]["reviewed"])
        self.assertEqual(self.svc.summary()["newCount"], 0)
        self.reply(note)
        self.assertEqual(self.svc.view_activity()["apps"][0]["dests"][0]["block"]["state"], "on")
        self.assertEqual(self.svc.block(self.curl, "example.org"), "")   # twice is the same block
        self.assertEqual(len(self.svc.blocks_by_id), 1)

    def test_refused_rule_shows_an_error(self):
        self.svc.block(self.curl, "example.org")
        self.reply(self.notes()[0], code=PB.ERROR)
        self.assertEqual(self.svc.view_blocked()["items"][0]["state"], "error")
        self.assertEqual(self.svc.summary()["blockErrors"], 1)

    def test_protected_and_local_are_refused(self):
        self.svc.record(time.time(), conn(path="/usr/bin/tailscaled", ip="100.64.0.2", host=""), "allow")
        tailscale = self.svc.apps["/usr/bin/tailscaled"].id
        self.assertEqual(self.svc.block(tailscale, "100.64.0.2"), "protected")
        self.svc.record(time.time(), conn(path="/usr/lib/claude-code/claude", host="api.anthropic.com"), "allow")
        claude = self.svc.apps["/usr/lib/claude-code/claude"].id
        self.assertEqual(self.svc.block(claude, "anthropic.com"), "protected")
        self.svc.record(time.time(), conn(host="", ip="127.0.0.1"), "allow")
        self.assertEqual(self.svc.block(self.curl, "this PC"), "local")
        self.assertEqual(self.svc.block(self.curl, "nowhere.example"), "gone")
        self.assertFalse(self.notes())
        dest = [d for d in self.svc.view_activity()["apps"] if d["id"] == tailscale][0]["dests"][0]
        self.assertEqual(dest["blockable"], "protected")

    def test_interpreter_block_covers_every_script(self):
        self.svc.record(time.time(), conn(path="/usr/bin/python3", args=["python3", "/srv/sync.py"],
                                          host="api.example.net"), "allow")
        app = self.svc.apps["/usr/bin/python3 sync.py"].id
        self.assertEqual(self.svc.block(app, "example.net"), "")
        item = self.svc.view_blocked()["items"][0]
        self.assertEqual((item["appName"], item["every"]), ("python3: sync.py", "python3"))

    def test_unblock_deletes_the_rule(self):
        self.svc.block(self.curl, "example.org")
        self.notes()
        self.assertTrue(self.svc.unblock(1))
        [note] = self.notes()
        self.assertEqual((note.type, note.rules[0].name), (PB.DELETE_RULE, "netwatch-block-1"))
        self.assertIsNone(self.svc.view_new()["items"][0]["block"])
        self.assertFalse(self.svc.unblock(1))

    def test_pause_is_a_kill_switch_that_survives_restart(self):
        self.svc.block(self.curl, "example.org")
        self.notes()
        self.svc.pause_blocks(True)
        [note] = self.notes()
        self.assertEqual((note.type, note.rules[0].enabled), (PB.CHANGE_RULE, False))
        self.assertEqual(self.svc.view_blocked()["items"][0]["state"], "paused")
        again = nw.Netwatch(PB)
        try:
            self.assertTrue(again.summary()["blocksPaused"])
            self.assertFalse(again.rule_for(again.blocks_by_id[1]).enabled)
        finally:
            again.db.close()

    def test_connect_makes_the_daemon_match(self):
        self.svc.block(self.curl, "example.org")
        self.svc.record(time.time(), conn(path="/usr/bin/wget", host="cdn.example.com"), "allow")
        self.svc.block(self.svc.apps["/usr/bin/wget"].id, "example.com")
        matching = self.svc.rule_for(self.svc.blocks_by_id[1])
        stale = nw.block_rule(PB, "netwatch-block-99", "/usr/bin/old", "old.example", True, 1)
        foreign = PB.Rule(name="000-allow-ssh", action="allow")
        self.svc.sync_rules([matching, stale, foreign])
        notes = self.notes()
        self.assertEqual([(n.type, [r.name for r in n.rules]) for n in notes],
                         [(PB.DELETE_RULE, ["netwatch-block-99"]), (PB.CHANGE_RULE, ["netwatch-block-2"])])
        self.assertEqual(self.svc.applied, {1: "on", 2: "pending"})

    def test_stopped_connections_are_counted(self):
        self.svc.block(self.curl, "example.org")
        now = time.time()
        self.svc.record(now, conn(host="api.example.org"), "reject", "netwatch-block-1")
        self.svc.record(now + 1, conn(host="api.example.org"), "reject", "netwatch-block-1")   # a retry
        self.svc.record(now + 1, conn(host="api.example.org"), "reject", "netwatch-block-x")
        self.svc.flush()
        self.assertEqual(self.svc.view_blocked()["items"][0]["hits"], 1)

    def test_commands(self):
        writer = FakeWriter()
        client = nw.Client(writer)

        async def run():
            await self.svc.handle(client, {"cmd": "block", "app": self.curl, "dest": "example.org", "id": 1})
            await self.svc.handle(client, {"cmd": "block", "app": "1", "dest": "example.org", "id": 2})
            await self.svc.handle(client, {"cmd": "pause_blocks", "id": 3})
            await self.svc.handle(client, {"cmd": "unblock", "block": 1, "id": 4})
            await self.svc.handle(client, {"cmd": "watch", "tab": "blocked"})
        asyncio.run(run())
        replies = [json.loads(line) for line in writer.lines if '"reply"' in line]
        self.assertEqual([r["ok"] for r in replies], [True, False, True, True])
        self.assertEqual(replies[1]["error"], "gone")
        view = [json.loads(line) for line in writer.lines if '"tab":"blocked"' in line][-1]
        self.assertEqual((view["paused"], view["items"]), (True, []))


OWNER_TSV = "\n".join([
    "1.0.0.0\t1.0.0.255\t13335\tUS\tCLOUDFLARENET - Cloudflare, Inc.",
    "1.0.1.0\t1.0.3.255\t0\tNone\tNot routed",
    "5.9.0.0\t5.9.255.255\t24940\tDE\tHETZNER-AS Hetzner Online GmbH",
    "140.82.112.0\t140.82.127.255\t36459\tUS\tGITHUB - GitHub, Inc., US",
    "2606:4700::\t2606:4700:ffff:ffff:ffff:ffff:ffff:ffff\t13335\tUS\tCLOUDFLARENET - Cloudflare, Inc.",
    "junk line",
    "9.9.9.9\t1.1.1.1\t5\tUS\tbackwards range",
] * 1) + "\n"
SPAMHAUS = "\n".join([
    '{"cidr":"1.10.16.0/20","sblid":"SBL1","rir":"apnic"}',
    '{"cidr":"10.0.0.0/8","sblid":"SBL2","rir":"x"}',
    '{"cidr":"0.0.0.0/2","sblid":"SBL3","rir":"x"}',
    '{"cidr":"1.10.20.0/24","sblid":"SBL4","rir":"apnic"}',
    'not json',
    '{"type":"metadata","timestamp":1,"records":4}',
]) + "\n"
ET = "# comment\n101.32.116.104\n192.168.1.1\nnonsense\n"
HAGEZI = "# Title: test\nbad.example\nALSO-BAD.example\nnot a domain!\n<b>x</b>.com\n"


def write_feeds(folder, owners_lines=1500):
    os.makedirs(os.path.join(folder, "feeds"), exist_ok=True)
    import gzip as gz
    with gz.open(os.path.join(folder, "feeds", "owners"), "wt") as f:
        f.write(OWNER_TSV)
        for i in range(owners_lines):   # a real list is long; a short one is refused as broken
            f.write("%d.%d.0.0\t%d.%d.255.255\t%d\tXX\tFILLER-%d - Filler %d\n" % (
                20 + i // 250, i % 250, 20 + i // 250, i % 250, 64512 + i, i, i))
    for name, text in (("spamhaus4", SPAMHAUS), ("spamhaus6", ""), ("et", ET), ("hagezi", HAGEZI)):
        with open(os.path.join(folder, "feeds", name), "w") as f:
            f.write(text)


class Lists(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def test_owner_names(self):
        self.assertEqual(nw.owner_name("AMAZON-02 - Amazon.com, Inc."), "Amazon.com, Inc.")
        self.assertEqual(nw.owner_name("GITHUB - GitHub, Inc., US"), "GitHub, Inc.")
        self.assertEqual(nw.owner_name("A1HR A1 Hrvatska d.o.o."), "A1 Hrvatska d.o.o.")
        self.assertEqual(nw.owner_name("6R-NET"), "6R-NET")
        self.assertEqual(nw.owner_name("14190"), "")

    def test_ip_keys_sort_like_addresses(self):
        self.assertLess(nw.ip_key("1.2.3.4"), nw.ip_key("1.2.3.5"))
        self.assertLess(nw.ip_key("9.255.255.255"), nw.ip_key("10.0.0.0"))
        self.assertEqual(nw.ip_key("::ffff:1.2.3.4"), nw.ip_key("1.2.3.4"))
        self.assertEqual(len(nw.ip_key("fe80::1%enp4s0")), 16)
        with self.assertRaises(ValueError):
            nw.ip_key("nope")

    def test_bad_ranges_skip_private_and_merge(self):
        ranges = nw.bad_ranges([("spamhaus", "1.10.16.0/20"), ("spamhaus", "1.10.20.0/24"), ("spamhaus", "10.0.0.0/8"),
                                ("spamhaus", "0.0.0.0/2"), ("et", "100.64.0.2"), ("et", "8.8.4.4"), ("x", "junk")])
        self.assertEqual(len(ranges), 2)   # the /24 folds into the /20; private, tailnet and huge ones are dropped
        self.assertEqual(ranges[0][:2], (nw.ip_key("1.10.16.0"), nw.ip_key("1.10.31.255")))

    def test_build_and_look_up(self):
        write_feeds(self.dir)
        feeds = nw.Feeds(self.dir)
        self.assertFalse(feeds.ready)
        self.assertEqual(feeds.owner("1.1.1.1"), ("", 0))
        self.assertGreater(nw.build_owners(feeds.file("owners"), feeds.owners_path), 1000)
        self.assertEqual(nw.build_lists({f: feeds.file(f) for f in nw.LIST_FEEDS}, feeds.lists_path), (2, 2))
        feeds.open()
        self.assertTrue(feeds.ready)
        self.assertEqual(feeds.owner("1.0.0.7"), ("Cloudflare, Inc.", 13335))
        self.assertEqual(feeds.owner("5.9.1.1"), ("Hetzner Online GmbH", 24940))
        self.assertEqual(feeds.owner("2606:4700::1111"), ("Cloudflare, Inc.", 13335))
        self.assertEqual(feeds.owner("1.0.2.1"), ("", 0))      # not routed
        self.assertEqual(feeds.owner("192.168.1.1"), ("", 0))
        self.assertEqual(feeds.owner("garbage"), ("", 0))
        self.assertEqual(feeds.listed("", "1.10.17.3"), "spamhaus")
        self.assertEqual(feeds.listed("", "101.32.116.104"), "et")
        self.assertEqual(feeds.listed("", "192.168.1.1"), "")
        self.assertEqual(feeds.listed("cdn.bad.example", ""), "hagezi")
        self.assertEqual(feeds.listed("also-bad.example", ""), "hagezi")
        self.assertEqual(feeds.listed("notbad.example", ""), "")
        self.assertEqual(feeds.listed("example", ""), "")

    def test_broken_lists_keep_the_old_copy(self):
        os.makedirs(os.path.join(self.dir, "feeds"))
        empty = os.path.join(self.dir, "feeds", "hagezi")
        with open(empty, "w") as f:
            f.write("# nothing\n")
        with self.assertRaises(ValueError):
            nw.build_lists({"hagezi": empty}, os.path.join(self.dir, "lists.db"))
        self.assertFalse(os.path.exists(os.path.join(self.dir, "lists.db")))
        self.assertFalse(os.path.exists(os.path.join(self.dir, "lists.db.new")))


class Listed(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.saved = (nw.DB_PATH, nw.fetch)
        nw.DB_PATH = os.path.join(self.tmp.name, "t.db")
        write_feeds(self.tmp.name)
        self.svc = nw.Netwatch(PB)
        self.notified = []

        async def note(app, pair):
            self.notified.append((app.name, pair.dest))
        self.svc.notify_bad = note

    def tearDown(self):
        self.svc.db.close()
        nw.DB_PATH, nw.fetch = self.saved
        self.tmp.cleanup()

    def update(self):
        async def go():
            await self.svc.update_feeds()
        asyncio.run(go())

    def fake_fetch(self, url, path, cap, since=""):
        self.fetched.append(url)
        return "Tue, 08 Dec 2026 08:00:00 GMT"   # the files are already in place

    def test_updates_fetch_what_is_due_and_build(self):
        self.fetched = []
        nw.fetch = self.fake_fetch
        self.assertEqual(set(self.svc.feeds_due(time.time())), set(nw.FEEDS))
        self.update()
        self.assertEqual(len(self.fetched), len(nw.FEEDS))
        self.assertTrue(self.svc.feeds.ready)
        self.assertEqual(self.svc.feeds_due(time.time()), [])
        feeds = self.svc.summary()["feeds"]
        self.assertTrue(feeds["enabled"] and feeds["ready"] and feeds["updated"] and not feeds["error"])

    def test_missing_database_is_rebuilt_without_downloading(self):
        self.fetched = []
        nw.fetch = self.fake_fetch
        self.update()
        os.unlink(self.svc.feeds.lists_path)
        now = time.time()
        self.assertEqual(self.svc.feeds_due(now), [])
        self.assertTrue(self.svc.builds_missing(now))
        self.fetched = []
        self.update()
        self.assertEqual(self.fetched, [])
        self.assertTrue(os.path.exists(self.svc.feeds.lists_path))
        self.assertFalse(self.svc.builds_missing(now))

    def test_switched_off_means_no_downloads(self):
        self.fetched = []
        nw.fetch = self.fake_fetch
        self.svc.set_feeds(False)
        self.update()
        self.assertEqual(self.fetched, [])
        self.assertTrue(self.svc.feeds.ready)   # the copies already here are still used

    def test_failed_download_is_retried_later_not_hammered(self):
        def broken(url, path, cap, since=""):
            raise urllib_error()
        nw.fetch = broken
        self.update()
        self.assertTrue(self.svc.summary()["feeds"]["error"])
        self.assertEqual(self.svc.feeds_due(time.time()), [])   # an hour before the next try
        self.assertTrue(self.svc.feeds_due(time.time() + nw.FEED_RETRY + 1))

    def listed_connections(self):
        self.fetched = []
        nw.fetch = self.fake_fetch
        self.update()

        async def go():
            # still learning: a known-bad place counts anyway
            self.svc.record(time.time(), conn(host="cdn.bad.example", ip="5.9.1.1"), "allow")
            self.svc.record(time.time(), conn(path="/opt/google/chrome/chrome", host="login.bad.example"), "allow")
            self.svc.record(time.time(), conn(path="/opt/google/chrome/chrome", host="fine.example.net"), "allow")
            self.svc.record(time.time(), conn(host="", ip="1.10.17.3"), "allow")
            await asyncio.sleep(0)
        asyncio.run(go())

    def test_known_bad_destinations_are_flagged(self):
        self.listed_connections()
        self.assertEqual(self.svc.summary()["badCount"], 3)
        items = {(i["appName"], i["dest"]): i for i in self.svc.view_new()["items"]}
        self.assertEqual(items[("curl", "bad.example")]["listed"], "hagezi")
        self.assertEqual(items[("curl", "bad.example")]["level"], "bad")
        self.assertEqual(items[("curl", "1.10.17.0/24")]["listed"], "spamhaus")
        self.assertEqual(items[("Google Chrome", "bad.example")]["level"], "bad")
        self.assertNotIn(("Google Chrome", "example.net"), items)   # the browser keeps no ordinary destinations
        self.assertEqual(len(self.notified), 2)   # once per app per ten minutes
        dest = [d for a in self.svc.view_activity()["apps"] if a["name"] == "curl" for d in a["dests"]
                if d["dest"] == "bad.example"][0]
        self.assertEqual((dest["level"], dest["owner"]), ("bad", "Hetzner Online GmbH"))

    def test_trust_and_seen_clear_the_alarm(self):
        self.listed_connections()
        item = [i for i in self.svc.view_new()["items"] if i["dest"] == "1.10.17.0/24"][0]
        self.svc.trust_pair(item["pair"])
        self.assertEqual(self.svc.summary()["badCount"], 2)
        self.svc.seen_all()
        self.assertEqual(self.svc.summary()["badCount"], 0)
        levels = {i["dest"]: i["level"] for i in self.svc.view_new()["items"]}
        self.assertEqual(levels["bad.example"], "warn")

    def test_claude_is_told(self):
        self.listed_connections()
        app = self.svc.apps["/usr/bin/curl"]
        facts, _pid = asyncio.run(self.svc.facts(app, "bad.example"))
        self.assertEqual(facts["network_owner"], "Hetzner Online GmbH (AS24940)")
        self.assertIn("HaGeZi", facts["on_known_bad_list"])

    def test_switch(self):
        writer = FakeWriter()
        client = nw.Client(writer)

        async def run():
            await self.svc.handle(client, {"cmd": "feeds", "on": False, "id": 1})
            await self.svc.handle(client, {"cmd": "feeds", "on": "no", "id": 2})
        asyncio.run(run())
        replies = [json.loads(line) for line in writer.lines if '"reply"' in line]
        self.assertEqual([r["ok"] for r in replies], [True, False])
        again = nw.Netwatch(PB)
        try:
            self.assertFalse(again.summary()["feeds"]["enabled"])
        finally:
            again.db.close()


class Questions(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.saved = nw.DB_PATH
        nw.DB_PATH = os.path.join(self.tmp.name, "t.db")
        self.svc = nw.Netwatch(PB)
        self.svc.first_event = time.time() - nw.LEARN_SECONDS - 60
        self.svc.record(time.time(), conn(host="api.example.org"), "allow")   # curl is known
        self.screen = nw.Client(FakeWriter())
        self.screen.popups = True
        self.svc.clients.add(self.screen)
        self.notified = []

        async def note(app, pair):
            self.notified.append(app.name)
        self.svc.notify_bad = note

    def tearDown(self):
        self.svc.db.close()
        nw.DB_PATH = self.saved
        self.tmp.cleanup()

    def ask(self, c):
        async def go():
            return await self.svc.ask_rule(c, None)
        return asyncio.run(go())

    def notes(self):
        out = []
        while not self.svc.notes.empty():
            out.append(self.svc.notes.get_nowait())
        return out

    def held(self, rule):
        return rule.name.startswith(nw.HOLD_PREFIX)

    def test_a_new_program_is_held_and_asked_about(self):
        rule = self.ask(conn(path="/opt/new/tool", host="cdn.example.net"))
        self.assertTrue(self.held(rule))
        self.assertEqual((rule.action, rule.duration), ("deny", "%ds" % nw.HOLD_RULE_SECONDS))
        self.assertEqual((rule.operator.operand, rule.operator.data), ("process.path", "/opt/new/tool"))
        [q] = self.svc.summary()["questions"]
        self.assertEqual((q["appName"], q["dest"], q["reason"], q["appId"]), ("tool", "example.net", "new", 0))
        self.assertAlmostEqual(q["deadline"], time.time() + nw.QUESTION_SECONDS, delta=2)
        # its other connections match the hold; one that reaches us anyway is let through, not asked twice
        self.assertFalse(self.held(self.ask(conn(path="/opt/new/tool", host="other.example.com"))))
        self.assertEqual(len(self.svc.summary()["questions"]), 1)

    def test_what_is_not_asked(self):
        for c in (conn(host="api.example.org"),                              # known program
                  conn(path="/usr/bin/tailscaled", host="x.example.com"),     # protected
                  conn(path="/opt/new/tool", host="localhost", ip="127.0.0.1"),
                  conn(path="", host="x.example.com")):                       # no program
            self.assertFalse(self.held(self.ask(c)), c)
        self.assertEqual(self.svc.summary()["questions"], [])

    def test_a_program_that_only_talked_to_this_pc_is_asked_about_when_it_goes_online(self):
        tool = "/opt/new/tool"
        for c in (conn(path=tool, host="localhost", ip="127.0.0.1"),
                  conn(path=tool, host="", ip="224.0.0.251", port=5353, proto="udp")):   # looks for devices nearby
            self.assertFalse(self.held(self.ask(c)), c)
            self.svc.record(time.time(), c, "allow")
        self.assertTrue(self.held(self.ask(conn(path=tool, host="cdn.example.net"))))
        [q] = self.svc.summary()["questions"]
        self.assertEqual((q["reason"], q["appId"]), ("new", self.svc.apps[tool].id))
        self.assertEqual(self.svc.answer(q["id"], "allow"), "")
        # It has been online now, even if no event has said so yet: its other places go to the New tab.
        self.assertFalse(self.held(self.ask(conn(path=tool, host="other.example.com"))))

    def test_going_online_is_asked_about_once(self):
        tool = "/opt/new/tool"
        self.svc.record(time.time(), conn(path=tool, host="localhost", ip="127.0.0.1"), "allow")
        self.assertTrue(self.held(self.ask(conn(path=tool, host="cdn.example.net"))))
        self.svc.record(time.time(), conn(path=tool, host="cdn.example.net"), "deny", "netwatch-hold-1")
        self.svc.lift_all()   # no answer
        self.assertFalse(self.held(self.ask(conn(path=tool, host="other.example.com"))))

    def test_ok_for_this_pc_is_not_ok_for_the_internet(self):
        tool = "/opt/new/tool"
        self.svc.record(time.time(), conn(path=tool, host="localhost", ip="127.0.0.1"), "allow")
        app = self.svc.apps[tool]
        self.svc.trust_pair(self.svc.pairs[(app.id, "localhost")].id)
        self.assertEqual(app.approved, "you")
        self.svc.set_trust_all(app.id, True)    # trusted to go anywhere: that covers it
        self.assertFalse(self.held(self.ask(conn(path=tool, host="cdn.example.net"))))
        self.svc.set_trust_all(app.id, False)
        self.assertTrue(self.held(self.ask(conn(path=tool, host="cdn.example.net"))))

    def test_a_browser_that_talked_to_this_pc_first_is_asked_about(self):
        chrome = "/opt/google/chrome/chrome"
        self.svc.record(time.time(), conn(path=chrome, host="localhost", ip="127.0.0.1"), "allow")
        self.assertTrue(self.held(self.ask(conn(path=chrome, host="cdn.example.net"))))
        self.svc.lift_all()
        self.svc.record(time.time(), conn(path=chrome, host="cdn.example.net"), "allow")   # keeps no destinations
        self.assertFalse(self.held(self.ask(conn(path=chrome, host="other.example.com"))))

    def test_whether_it_has_been_online_survives_a_restart(self):
        self.svc.record(time.time(), conn(path="/opt/a", host="localhost", ip="127.0.0.1"), "allow")
        self.svc.record(time.time(), conn(path="/opt/b", host="cdn.example.net"), "allow")
        self.svc.flush()
        again = nw.Netwatch(PB)
        try:
            self.assertEqual([again.apps[p].online for p in ("/opt/a", "/opt/b")], [0, 1])
        finally:
            again.db.close()

    def test_a_script_is_held_by_process_not_interpreter(self):
        rule = self.ask(conn(path="/usr/bin/python3", args=["python3", "sync.py"], host="api.example.org"))
        self.assertEqual((rule.operator.operand, rule.operator.data), ("process.id", "42"))

    def test_a_known_program_going_somewhere_listed_is_asked_about(self):
        self.svc.feeds.listed = lambda host, ip: "hagezi" if host.endswith("bad.example") else ""
        rule = self.ask(conn(host="login.bad.example"))
        self.assertTrue(self.held(rule))
        self.assertEqual([o.operand for o in rule.operator.list], ["process.path", "dest.host"])
        [q] = self.svc.summary()["questions"]
        self.assertEqual((q["reason"], q["listed"]), ("listed", "hagezi"))

    def test_only_when_switched_on_and_a_screen_can_show_it(self):
        self.svc.first_event = time.time()   # still learning: auto waits
        self.assertFalse(self.held(self.ask(conn(path="/opt/a"))))
        self.svc.set_ask_mode("on")
        self.assertTrue(self.held(self.ask(conn(path="/opt/b"))))
        self.svc.set_ask_mode("off")
        self.assertEqual(self.svc.questions, {})   # switched off: lifted at once
        self.assertFalse(self.held(self.ask(conn(path="/opt/c"))))
        self.svc.set_ask_mode("on")
        self.screen.popups = False                 # a fullscreen window
        self.assertFalse(self.held(self.ask(conn(path="/opt/d"))))
        self.assertEqual(nw.Netwatch(PB).ask_mode, "on")

    def test_allow_trusts_and_lifts(self):
        rule = self.ask(conn(path="/opt/new/tool", host="cdn.example.net"))
        self.notes()
        qid = self.svc.summary()["questions"][0]["id"]
        self.assertEqual(self.svc.answer(qid, "allow"), "")
        [note] = self.notes()
        self.assertEqual((note.type, note.rules[0].name), (PB.DELETE_RULE, rule.name))
        app = self.svc.apps["/opt/new/tool"]
        self.assertEqual(self.svc.pairs[(app.id, "example.net")].state, "trusted")
        self.assertEqual(self.svc.summary()["questions"], [])

    def test_block_blocks_before_lifting(self):
        rule = self.ask(conn(path="/opt/new/tool", host="cdn.example.net"))
        self.notes()
        qid = self.svc.summary()["questions"][0]["id"]
        self.assertEqual(self.svc.answer(qid, "block"), "")
        change, delete = self.notes()
        self.assertEqual((change.type, change.rules[0].action), (PB.CHANGE_RULE, "reject"))
        self.assertEqual((delete.type, delete.rules[0].name), (PB.DELETE_RULE, rule.name))
        self.assertEqual(len(self.svc.blocks_by_id), 1)

    def test_no_answer_lets_it_through_and_is_not_asked_again_today(self):
        self.ask(conn(path="/opt/new/tool", host="cdn.example.net"))
        q = list(self.svc.questions.values())[0]
        self.assertTrue(self.svc.keep(q["id"]))
        q["created"] -= 100
        q["deadline"] = time.time() - 1
        self.assertTrue(self.svc.check_questions(time.time()))
        self.assertEqual(self.svc.questions, {})
        self.svc.apps.pop("/opt/new/tool", None)   # even if it still counted as new
        self.assertFalse(self.held(self.ask(conn(path="/opt/new/tool", host="cdn.example.net"))))

    def test_keep_buys_time_up_to_a_limit(self):
        self.ask(conn(path="/opt/new/tool"))
        q = list(self.svc.questions.values())[0]
        q["created"] -= nw.QUESTION_MAX
        self.svc.keep(q["id"])
        self.assertLessEqual(q["deadline"], q["created"] + nw.QUESTION_MAX)

    def test_losing_the_screen_lifts_everything(self):
        self.ask(conn(path="/opt/a"))
        self.ask(conn(path="/opt/b"))
        self.notes()

        async def go():
            await self.svc.handle(self.screen, {"cmd": "popups", "ready": False, "id": 1})
        asyncio.run(go())
        self.assertEqual(self.svc.questions, {})
        self.assertEqual([n.type for n in self.notes()], [PB.DELETE_RULE, PB.DELETE_RULE])

    def test_limits(self):
        for i in range(nw.QUESTIONS_OPEN_MAX + 2):
            self.ask(conn(path="/opt/p%d" % i))
        self.assertEqual(len(self.svc.questions), nw.QUESTIONS_OPEN_MAX)
        self.svc.questions.clear()
        self.svc.question_times.extend([time.time()] * nw.QUESTIONS_PER_HOUR)
        self.assertFalse(self.held(self.ask(conn(path="/opt/q"))))

    def test_held_attempts_are_not_counted_as_blocks(self):
        self.svc.record(time.time(), conn(path="/opt/new/tool", host="cdn.example.net"), "deny", "netwatch-hold-7")
        dest = [d for a in self.svc.view_activity()["apps"] if a["name"] == "tool" for d in a["dests"]][0]
        self.assertEqual(dest["blocked"], 0)

    def test_no_notification_for_what_a_card_shows(self):
        self.svc.feeds.listed = lambda host, ip: "hagezi" if host.endswith("bad.example") else ""
        self.assertTrue(self.held(self.ask(conn(host="login.bad.example"))))

        async def go():
            self.svc.record(time.time(), conn(host="login.bad.example"), "deny", "netwatch-hold-1")
            await asyncio.sleep(0)
        asyncio.run(go())
        self.assertEqual(self.notified, [])

    def test_daemon_restart_drops_holds(self):
        self.ask(conn(path="/opt/a"))
        self.notes()
        stray = nw.hold_rule(PB, "netwatch-hold-1", [{"type": "simple", "operand": "process.path", "data": "/x"}])
        self.svc.sync_rules([stray])
        self.assertEqual(self.svc.questions, {})
        [note] = self.notes()
        self.assertEqual((note.type, note.rules[0].name), (PB.DELETE_RULE, "netwatch-hold-1"))

    def test_ending_learning_early(self):
        self.svc.first_event = time.time() - 3600
        self.svc.record(time.time(), conn(host="old.example.com"), "allow")
        self.assertTrue(self.svc.end_learning())
        self.assertEqual(self.svc.summary()["learning"], 0)
        self.svc.record(time.time(), conn(host="fresh.example.net"), "allow")
        states = {p.dest: p.state for p in self.svc.pairs_by_id.values()}
        self.assertEqual((states["example.com"], states["example.net"]), ("known", "new"))
        self.assertEqual(nw.Netwatch(PB).summary()["learning"], 0)   # saved

    def test_commands(self):
        self.ask(conn(path="/opt/new/tool"))
        qid = list(self.svc.questions)[0]
        writer = FakeWriter()
        client = nw.Client(writer)

        async def run():
            await self.svc.handle(client, {"cmd": "keep", "question": qid, "id": 1})
            await self.svc.handle(client, {"cmd": "answer", "question": qid, "choice": "maybe", "id": 2})
            await self.svc.handle(client, {"cmd": "answer", "question": qid, "choice": "later", "id": 3})
            await self.svc.handle(client, {"cmd": "answer", "question": qid, "choice": "allow", "id": 4})
            await self.svc.handle(client, {"cmd": "ask_mode", "mode": "sometimes", "id": 5})
            await self.svc.handle(client, {"cmd": "ask_mode", "mode": "off", "id": 6})
        asyncio.run(run())
        replies = [json.loads(line) for line in writer.lines if '"reply"' in line]
        self.assertEqual([r["ok"] for r in replies], [True, False, True, False, False, True])
        self.assertEqual(self.svc.summary()["ask"]["mode"], "off")


DOCKER = [
    {"Id": "a" * 64, "Names": ["/reports-api-1"], "Image": "example/metrics-api:latest",
     "NetworkSettings": {"Networks": {"metrics": {"IPAddress": "172.21.7.3", "GlobalIPv6Address": ""}}}},
    {"Id": "b" * 64, "Names": ["/billing-web-1"], "Image": "billing:2",
     "NetworkSettings": {"Networks": {"backend": {"IPAddress": "172.22.8.3"}, "db": {"IPAddress": "172.23.9.4"}}}},
    {"Id": "not-an-id", "Names": ["/junk"]},
    "junk",
]


def from_container(ip="172.21.7.3", path="/usr/bin/curl", host="example.com", pid=4242, **kw):
    c = conn(path=path, host=host, **kw)
    c.src_ip, c.process_id = ip, pid
    return c


class Containers(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.saved = (nw.DB_PATH, nw.read_containers, nw.local_addresses)
        self.addresses = {"192.168.1.5", "127.0.0.1", "::1", "172.21.7.1"}
        nw.local_addresses = lambda: set(self.addresses)
        nw.DB_PATH = os.path.join(self.tmp.name, "t.db")
        self.listing = list(DOCKER)
        nw.read_containers = lambda path=nw.DOCKER_SOCK, get=None: nw.parse_containers(self.listing)
        self.svc = nw.Netwatch(PB)
        self.svc.first_event = time.time() - nw.LEARN_SECONDS - 60
        self.svc.containers_since = time.time() - nw.CONTAINER_LEARN_SECONDS - 60
        self.svc.local_ips, self.svc.local_ips_at = {"192.168.1.5", "127.0.0.1", "::1", "172.21.7.1"}, time.time()
        self.refresh()

    def tearDown(self):
        self.svc.db.close()
        nw.DB_PATH, nw.read_containers, nw.local_addresses = self.saved
        self.tmp.cleanup()

    def refresh(self):
        self.svc.containers_tried = 0
        asyncio.run(self.svc.refresh_containers())

    def notes(self):
        out = []
        while not self.svc.notes.empty():
            out.append(self.svc.notes.get_nowait())
        return out

    def test_containers_get_a_quiet_first_hour(self):
        self.svc.containers_since = 0.0
        self.svc.set_ask_mode("on")
        screen = nw.Client(FakeWriter())
        screen.popups = True
        self.svc.clients.add(screen)
        self.svc.record(time.time(), from_container(), "allow")
        self.assertTrue(self.svc.containers_since)
        [pair] = self.svc.pairs.values()
        self.assertEqual(pair.state, "known")
        def held(c):
            return asyncio.run(self.svc.ask_rule(c, None)).name.startswith(nw.HOLD_PREFIX)
        self.assertFalse(held(from_container(ip="172.22.8.3")))   # billing-web: new, but learned
        self.assertTrue(held(conn(path="/usr/bin/wget")))         # this PC: asked as before
        self.svc.end_learning()
        self.assertTrue(held(from_container(ip="172.22.8.3", pid=5151)))

    def test_docker_list_parsing(self):
        found = nw.parse_containers(DOCKER)
        self.assertEqual(sorted(i["name"] for i in found.values()), ["billing-web-1", "reports-api-1"])
        self.assertEqual(found["b" * 64]["ips"], ["172.22.8.3", "172.23.9.4"])
        self.assertEqual(nw.parse_containers({"message": "nope"}), {})

    def test_a_rebuilt_image_is_named_from_the_containers_config(self):
        listing = [dict(DOCKER[0], Image="sha256:" + "3" * 64), dict(DOCKER[1], Image="b2faecd8464f")]
        asked = []

        def get(path, what):
            asked.append(what)
            if what == "/containers/json":
                return listing
            if what == "/containers/%s/json" % ("a" * 64):
                return {"Config": {"Image": "example/metrics-api:dev"}}
            raise OSError("Docker answered 500")
        nw._started_from.clear()
        read = self.saved[1]   # the real one; setUp put in a stand-in
        found = read("/nowhere", get)
        self.assertEqual(found["a" * 64]["image"], "example/metrics-api:dev")
        self.assertEqual(found["b" * 64]["image"], "b2faecd8464f")   # no name to be had: the id stays
        read("/nowhere", get)
        self.assertEqual(asked.count("/containers/%s/json" % ("a" * 64)), 1)   # read once
        self.assertEqual(asked.count("/containers/%s/json" % ("b" * 64)), 2)   # failed: tried again

    def test_this_pcs_own_programs_never_become_containers(self):
        # avahi announcing on a new bridge's link-local address
        self.svc.record(time.time(), from_container(ip="fe80::b005:50ff:fe96:dadf", path="/usr/bin/avahi-daemon"), "allow")
        # Chrome from the address of a Docker network made since the last look
        self.addresses.add("10.89.0.1")
        self.svc.local_ips_at = time.time() - 3
        self.svc.record(time.time(), from_container(ip="10.89.0.1", path="/opt/google/chrome/chrome"), "allow")
        self.assertEqual([a.container for a in self.svc.apps.values()], ["", ""])
        self.assertEqual(sorted(a.name for a in self.svc.apps.values()), ["Google Chrome", "avahi-daemon"])

    def test_an_address_that_just_came_up_is_this_pcs(self):
        # At boot: the list was read a moment ago, and the network came up right after.
        self.svc.local_ips_at = time.time()
        self.addresses.add("10.89.0.1")
        self.svc.record(time.time(), from_container(ip="10.89.0.1", path="/usr/bin/NetworkManager"), "allow")
        self.assertEqual([a.container for a in self.svc.apps.values()], [""])

    def test_an_address_that_just_went_was_this_pcs(self):
        self.addresses.add("10.89.0.1")
        self.svc.read_local_ips(time.time())
        self.addresses.discard("10.89.0.1")
        self.svc.read_local_ips(time.time())
        late = from_container(ip="10.89.0.1")
        self.assertFalse(self.svc.forwarded(late))
        self.svc.gone_ips["10.89.0.1"] -= nw.IPS_GRACE + 1
        self.assertTrue(self.svc.forwarded(late))

    def test_a_containers_address_is_not_looked_up_for_every_connection(self):
        looks = []
        nw.local_addresses = lambda: looks.append(1) or set(self.addresses)
        for _ in range(50):
            self.assertTrue(self.svc.forwarded(from_container(ip="172.30.0.9")))   # no container known there
            self.assertTrue(self.svc.forwarded(from_container()))
        self.assertEqual(len(looks), 1)

    def started(self, letter, name, image, ip):
        self.listing.append({"Id": letter * 64, "Names": ["/" + name], "Image": image,
                             "NetworkSettings": {"Networks": {"n": {"IPAddress": ip}}}})
        self.refresh()

    def test_trust_goes_to_the_next_container_of_an_image(self):
        ip = "172.30.0.9"
        for letter, name, path in (("c", "run_one", "/usr/bin/curl"), ("d", "run_two", "/usr/bin/wget")):
            self.started(letter, name, "example/builder:dev", ip)
            self.svc.record(time.time(), from_container(ip=ip, path=path), "allow")
            self.svc.trust_pair(list(self.svc.pairs_by_id)[-1])
            self.listing.pop()
        self.started("e", "run_three", "example/builder:dev", ip)
        c = from_container(ip=ip, path="/usr/bin/git", host="example.org")
        self.assertEqual(self.svc.folder_for(c, "run_three"), "image:example/builder:dev")
        self.assertEqual(asyncio.run(self.svc.approval_for(c)), "folder")
        self.svc.record(time.time(), c, "allow")
        self.assertEqual(list(self.svc.pairs.values())[-1].state, "known")
        # a known-bad place is flagged all the same
        self.svc.feeds.listed = lambda host, ip: "hagezi" if host == "bad.example.net" else ""
        self.svc.warn = lambda app, pair: None
        self.svc.record(time.time(), from_container(ip=ip, path="/usr/bin/git", host="bad.example.net"), "allow")
        self.assertEqual([i["dest"] for i in self.svc.view_new()["items"]], ["example.net"])
        # another image, or one with no name to go by, starts from nothing
        self.listing.pop()
        self.started("f", "other", "example/other:dev", ip)
        self.assertEqual(asyncio.run(self.svc.approval_for(from_container(ip=ip, path="/usr/bin/nc"))), "")
        self.listing.pop()
        self.started("9", "bare", "0123456789ab", ip)
        self.assertEqual(self.svc.folder_for(c, "bare"), "container:bare")

    def test_an_address_never_collects_trust(self):
        for path in ("/usr/bin/curl", "/usr/bin/wget"):
            self.svc.record(time.time(), from_container(ip="172.30.0.9", path=path), "allow")
            self.svc.trust_pair(list(self.svc.pairs_by_id)[-1])
        self.assertEqual({a.folder for a in self.svc.apps.values()}, {""})
        self.assertEqual(asyncio.run(self.svc.approval_for(from_container(ip="172.30.0.9", path="/usr/bin/git"))), "")

    def test_trust_an_address_collected_before_is_taken_back(self):
        for path in ("/usr/bin/curl", "/usr/bin/git"):
            self.svc.record(time.time(), from_container(ip="172.30.0.9", path=path), "allow")
        for app, approved in zip(self.svc.apps.values(), ("you", "folder")):
            app.folder, app.approved, app.dirty = "container:container at 172.30.0.9", approved, True
        self.svc.flush()
        self.svc.db.close()
        self.svc = nw.Netwatch(PB)
        self.assertEqual([(a.folder, a.approved) for a in self.svc.apps.values()], [("", "you"), ("", "")])

    def test_unnamed_containers_are_forgotten_after_a_day(self):
        for path in ("/usr/bin/curl", "/usr/bin/wget"):
            self.svc.record(time.time(), from_container(ip="172.30.0.9", path=path), "allow")
        self.svc.record(time.time(), from_container(), "allow")
        curl, wget, named = self.svc.apps.values()
        self.assertEqual(self.svc.block(wget.id, "example.com"), "")
        self.svc.prune()
        self.assertEqual(len(self.svc.apps), 3)   # seen today
        for app in (curl, wget, named):
            app.last_seen -= nw.UNNAMED_KEEP_SECONDS + 60
        self.svc.prune()
        self.assertEqual(list(self.svc.apps.values()), [wget, named])   # one is blocked, one has a name

    def test_local_addresses_include_loopback(self):
        self.assertIn("127.0.0.1", self.saved[2]())
        self.assertEqual(nw.container_id(-1), "")
        self.assertEqual(nw.container_id(os.getpid()), "")

    def test_a_containers_programs_are_apps_of_their_own(self):
        self.svc.record(time.time(), conn(host="example.com"), "allow")
        self.svc.record(time.time(), from_container(), "allow")
        names = sorted(a.name for a in self.svc.apps.values())
        self.assertEqual(names, ["curl", "reports-api-1: curl"])
        mine = [a for a in self.svc.view_activity()["apps"] if a["container"]][0]
        self.assertEqual((mine["container"], mine["image"], mine["path"]),
                         ("reports-api-1", "example/metrics-api:latest", "/usr/bin/curl"))

    def test_unknown_container_and_unidentified_process(self):
        self.svc.record(time.time(), from_container(ip="172.30.0.9"), "allow")
        self.svc.record(time.time(), from_container(ip="172.22.8.3", path="", pid=0), "allow")
        names = sorted(a.name for a in self.svc.apps.values())
        self.assertEqual(names, ["billing-web-1", "container at 172.30.0.9: curl"])

    def test_blocks_are_scoped_to_the_container_and_follow_it(self):
        self.svc.record(time.time(), conn(host="example.com"), "allow")
        self.svc.record(time.time(), from_container(), "allow")
        mine = [a for a in self.svc.apps.values() if a.container][0]
        host = [a for a in self.svc.apps.values() if not a.container][0]
        self.assertEqual(self.svc.block(mine.id, "example.com"), "")
        self.assertEqual(self.svc.block(host.id, "example.com"), "")   # this PC's curl: a block of its own
        self.assertEqual(len(self.svc.blocks_by_id), 2)
        first = self.notes()[0].rules[0]
        self.assertEqual([o.operand for o in first.operator.list], ["process.path", "source.ip", "dest.host"])
        self.assertEqual(first.operator.list[1].data, "^(172\\.21\\.7\\.3)$")
        # recreated with another address: the rule follows
        self.listing[0] = dict(DOCKER[0], NetworkSettings={"Networks": {"metrics": {"IPAddress": "172.21.7.7"}}})
        self.refresh()
        [note] = self.notes()
        self.assertEqual((note.type, note.rules[0].operator.list[1].data), (PB.CHANGE_RULE, "^(172\\.21\\.7\\.7)$"))
        self.refresh()
        self.assertEqual(self.notes(), [])   # nothing changed, nothing sent

    def test_a_stopped_containers_block_matches_nothing_until_it_is_back(self):
        self.svc.record(time.time(), from_container(), "allow")
        mine = [a for a in self.svc.apps.values() if a.container][0]
        self.svc.last_ips.clear()
        self.listing.pop(0)
        self.refresh()
        self.svc.block(mine.id, "example.com")
        self.assertEqual(self.notes()[-1].rules[0].operator.list[1].data, "^-$")

    def test_questions_hold_the_containers_process_not_this_pcs_program(self):
        self.svc.set_ask_mode("on")
        screen = nw.Client(FakeWriter())
        screen.popups = True
        self.svc.clients.add(screen)
        self.svc.record(time.time(), conn(host="example.com"), "allow")   # this PC's curl is known
        rule = asyncio.run(self.svc.ask_rule(from_container(), None))
        self.assertEqual((rule.operator.operand, rule.operator.data), ("process.id", "4242"))
        rule = asyncio.run(self.svc.ask_rule(from_container(ip="172.22.8.3", path="", pid=0), None))
        self.assertEqual((rule.operator.operand, rule.operator.data), ("source.ip", "172.22.8.3"))
        q = self.svc.summary()["questions"][0]
        self.assertEqual((q["appName"], q["container"], q["image"]),
                         ("reports-api-1: curl", "reports-api-1", "example/metrics-api:latest"))

    def test_claude_hears_about_the_container(self):
        self.svc.record(time.time(), from_container(), "allow")
        mine = [a for a in self.svc.apps.values() if a.container][0]
        facts, _ = asyncio.run(self.svc.facts(mine, "example.com"))
        self.assertEqual(facts["runs_in_docker_container"], "reports-api-1")
        self.assertEqual(facts["container_image"], "metrics-api:latest")
        self.assertIn("container", facts["installed_by_package"])

    def test_no_program_on_this_pc_means_no_block(self):
        self.svc.record(time.time(), conn(path="", host="example.com"), "allow")
        app = self.svc.apps["unknown"]
        self.assertEqual(self.svc.can_block(app, "example.com"), "unsupported")

    def test_older_database_is_upgraded(self):
        self.svc.db.close()
        path = os.path.join(self.tmp.name, "old.db")
        db = sqlite3.connect(path)
        db.executescript("""
            CREATE TABLE apps(id INTEGER PRIMARY KEY, key TEXT UNIQUE NOT NULL, name TEXT NOT NULL, path TEXT NOT NULL,
              uid INTEGER, first_seen INTEGER, last_seen INTEGER, hits INTEGER DEFAULT 0, trust_all INTEGER DEFAULT 0);
            CREATE TABLE blocks(id INTEGER PRIMARY KEY, path TEXT NOT NULL, dest TEXT NOT NULL, app_name TEXT NOT NULL,
              wide INTEGER DEFAULT 0, created INTEGER, hits INTEGER DEFAULT 0, last_hit INTEGER DEFAULT 0,
              UNIQUE(path, dest));
            INSERT INTO apps(key,name,path,uid,first_seen,last_seen) VALUES('/usr/bin/curl','curl','/usr/bin/curl',1000,1,1);
            INSERT INTO blocks(path,dest,app_name,created) VALUES('/usr/bin/curl','example.com','curl',1);""")
        db.commit()
        db.close()
        nw.DB_PATH = path
        self.svc = nw.Netwatch(PB)
        self.assertEqual(self.svc.apps["/usr/bin/curl"].container, "")
        [block] = self.svc.blocks_by_id.values()
        self.assertEqual((block.path, block.dest, block.container), ("/usr/bin/curl", "example.com", ""))


HOMEDIR = nw.HOME


def script(name, folder=HOMEDIR + "/code/maps", python="/usr/bin/python3.14", pid=100):
    c = conn(path=python, args=["python3", name], cwd=folder, host="example.org")
    c.process_id = pid
    return c


class Calmer(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.saved = (nw.DB_PATH, nw.package_signed)
        nw.DB_PATH = os.path.join(self.tmp.name, "t.db")
        PACKAGES.clear()
        PACKAGES.update({"/usr/bin/yt-dlp": "yt-dlp", "/usr/bin/aurtool": "aurtool-git"})
        nw.package_signed = lambda name, root=None: name == "yt-dlp"
        self.svc = nw.Netwatch(PB)
        self.svc.first_event = time.time() - nw.LEARN_SECONDS - 60
        self.svc.record(time.time(), conn(host="api.example.org"), "allow")   # curl is known
        self.screen = nw.Client(FakeWriter())
        self.screen.popups = True
        self.svc.clients.add(self.screen)

    def tearDown(self):
        self.svc.db.close()
        nw.DB_PATH, nw.package_signed = self.saved
        PACKAGES.clear()
        self.tmp.cleanup()

    def held(self, c):
        return asyncio.run(self.svc.ask_rule(c, None)).name.startswith(nw.HOLD_PREFIX)

    def answer_open(self, choice):
        [q] = self.svc.summary()["questions"]
        self.assertEqual(self.svc.answer(q["id"], choice), "")

    def app(self, name):
        return [a for a in self.svc.apps.values() if a.name == name][0]

    def test_script_file_and_folder(self):
        self.assertEqual(nw.script_file(["python3", "tools/x.py"], "/home/u/proj"), "/home/u/proj/tools/x.py")
        self.assertEqual(nw.script_file(["python3", "-u", "/a/b.py"], ""), "/a/b.py")
        self.assertEqual(nw.script_file(["python3", "-m", "unittest"], "/a"), "")
        self.assertEqual(nw.script_file(["python3", "-c", "print(1)"], "/a"), "")
        self.assertEqual(nw.script_file(["node", "/usr/bin/npx", "pkg"], "/a"), "")
        self.assertEqual(nw.script_file(["python3", "x.py"], ""), "")
        adb = HOMEDIR + "/Android/Sdk/platform-tools/adb"
        self.assertEqual(nw.program_folder(adb, [adb], ""), os.path.dirname(adb))
        self.assertEqual(nw.program_folder("/usr/bin/curl", ["curl"], ""), "")          # too wide
        self.assertEqual(nw.program_folder("/usr/bin/python3", ["python3", "save.py"], HOMEDIR + "/code/maps"),
                         HOMEDIR + "/code/maps")
        self.assertEqual(nw.program_folder("/usr/bin/python3", ["python3", "x.py"], "/tmp/t"), "")   # odd place
        self.assertEqual(nw.program_folder("/usr/bin/python3", ["python3", "x.py"], HOMEDIR), "")     # all of home
        self.assertEqual(nw.program_folder(HOMEDIR + "/Downloads/tool", ["tool"], ""), "")
        self.assertEqual(nw.program_folder("/usr/bin/python3", ["python3", "-m", "unittest"], HOMEDIR + "/x"), "")

    def test_package_signature_marks(self):
        root = os.path.join(self.tmp.name, "local")
        for entry, name, validation in (("yt-dlp-2026.1-1", "yt-dlp", "pgp"), ("yt-dlp-ejs-1.0-1", "yt-dlp-ejs", "none"),
                                        ("postman-bin-11-1", "postman-bin", "none")):
            os.makedirs(os.path.join(root, entry))
            with open(os.path.join(root, entry, "desc"), "w") as f:
                f.write("%%NAME%%\n%s\n\n%%VERSION%%\n1\n\n%%VALIDATION%%\n%s\n\n" % (name, validation))
        signed = self.saved[1]
        self.assertTrue(signed("yt-dlp", root))
        self.assertFalse(signed("yt-dlp-ejs", root))
        self.assertFalse(signed("postman-bin", root))
        self.assertFalse(signed("missing", root))

    def test_signed_packages_start_without_a_card(self):
        c = conn(path="/usr/bin/python3.14", args=["python3", "/usr/bin/yt-dlp", "URL"], host="youtube.com")
        self.assertFalse(self.held(c))
        self.svc.record(time.time(), c, "allow")
        app = self.app("python3.14: yt-dlp")
        self.assertEqual(app.approved, "signed")
        self.assertEqual([p.state for p in self.svc.pairs.values() if p.app_id == app.id], ["known"])
        self.assertTrue(self.held(conn(path="/usr/bin/aurtool")))                   # an AUR build: asked
        self.assertTrue(self.held(script("save.py")))                                # a script of yours: asked

    def test_signed_and_trusted_programs_that_talked_to_this_pc_first_still_start_without_a_card(self):
        c = conn(path="/usr/bin/python3.14", args=["python3", "/usr/bin/yt-dlp", "URL"], host="localhost", ip="127.0.0.1")
        self.svc.record(time.time(), c, "allow")
        c.dst_host, c.dst_ip = "youtube.com", "203.0.113.9"
        self.assertFalse(self.held(c))
        early = script("early.py", pid=199)
        early.dst_host, early.dst_ip = "localhost", "127.0.0.1"
        self.assertFalse(self.held(early))
        self.svc.record(time.time(), early, "allow")
        for i, name in enumerate(("save.py", "osm-outline.py")):
            self.assertTrue(self.held(script(name, pid=200 + i)))
            self.answer_open("allow")
        self.assertFalse(self.held(script("early.py", pid=199)))   # its folder came to be trusted meanwhile

    def test_a_signed_or_trusted_program_going_somewhere_listed_is_asked_about(self):
        self.svc.feeds.listed = lambda host, ip: "hagezi" if host.endswith("bad.example") else ""
        c = conn(path="/usr/bin/python3.14", args=["python3", "/usr/bin/yt-dlp", "URL"], host="login.bad.example")
        self.assertTrue(self.held(c))
        [q] = self.svc.summary()["questions"]
        self.assertEqual((q["reason"], q["listed"], q["appId"]), ("listed", "hagezi", 0))
        self.assertEqual(self.svc.answer(q["id"], "block"), "")
        self.assertEqual(len(self.svc.blocks_by_id), 1)

    def test_two_allowed_from_a_folder_and_it_is_trusted(self):
        for i, name in enumerate(("save.py", "outline.py")):
            self.assertTrue(self.held(script(name, pid=200 + i)))
            self.answer_open("allow")
        self.assertFalse(self.held(script("record_run.py", pid=300)))
        self.svc.record(time.time(), script("record_run.py", pid=300), "allow")
        app = self.app("python3.14: record_run.py")
        self.assertEqual((app.approved, app.folder), ("folder", HOMEDIR + "/code/maps"))
        self.assertNotIn(app.id, [i["app"] for i in self.svc.view_new()["items"]])   # nothing new to look at
        self.assertTrue(self.held(script("other.py", folder=HOMEDIR + "/code/other", pid=301)))
        # "Decide later" teaches nothing; a block takes the folder's trust away
        self.answer_open("later")
        self.assertEqual(self.app("python3.14: other.py").approved, "")
        self.assertEqual(self.svc.block(self.app("python3.14: save.py").id, "example.org"), "")
        self.assertTrue(self.held(script("fourth.py", pid=302)))

    def test_programs_first_seen_in_an_event_get_the_same_approval(self):
        c = conn(path="/usr/bin/python3.14", args=["python3", "/usr/bin/yt-dlp"], host="youtube.com")
        self.svc.record(time.time(), c, "allow")   # no question came first
        app = self.app("python3.14: yt-dlp")
        self.assertEqual(app.approved, "")
        asyncio.run(self.svc.approve_pending())
        self.assertEqual(app.approved, "signed")
        self.assertEqual([p.state for p in self.svc.pairs.values() if p.app_id == app.id], ["known"])
        self.assertFalse(self.svc.to_approve)

    def test_quiet_for_an_hour(self):
        self.assertTrue(self.held(script("save.py")))
        self.svc.set_quiet(60)
        self.assertFalse(self.svc.questions)   # the open card let go
        self.assertFalse(self.held(script("outline.py", pid=201)))
        self.assertGreater(self.svc.summary()["ask"]["quietUntil"], time.time() + 3500)
        self.svc.set_quiet(0)
        self.assertEqual(self.svc.summary()["ask"]["quietUntil"], 0)
        self.assertTrue(self.held(script("third.py", pid=202)))

    def test_the_new_tab_tidies_itself(self):
        now = time.time()
        for host in ("plainsite.com", "oddsite.com", "badsite.com", "freshsite.com"):
            self.svc.record(now, conn(host=host), "allow")
        pairs = {p.dest: p for p in self.svc.pairs.values()}
        for dest in ("plainsite.com", "oddsite.com", "badsite.com"):
            pairs[dest].first_seen = int(now - nw.NEW_LIST_SECONDS - 60)
        pairs["oddsite.com"].odd = "tmp"
        curl = self.app("curl")
        self.svc.verdicts[(curl.id, "badsite.com")] = {"state": "done", "level": "bad", "line": "x", "at": 1}
        self.assertEqual(self.svc.tidy_new(now), 1)
        self.assertEqual(pairs["plainsite.com"].state, "known")
        shown = sorted(i["dest"] for i in self.svc.view_new()["items"])
        self.assertEqual(shown, ["badsite.com", "example.org", "freshsite.com", "oddsite.com"])

    def new_dests(self):
        return sorted(i["dest"] for i in self.svc.view_new()["items"] if i["dest"] != "example.org")

    def test_what_stays_on_this_pc_is_not_new(self):
        now = time.time()
        for c in (conn(host="", ip="127.0.0.1", port=8069), conn(host="localhost", ip="127.0.0.1"),
                  conn(host="", ip="224.0.0.251", port=5353), conn(host="", ip="ff02::fb", port=5353),
                  conn(host="", ip="255.255.255.255", port=1716),
                  conn(path=nw.DOCKER_PROXY, host="", ip="172.30.0.9", port=8069)):
            self.svc.record(now, c, "allow")
        self.assertEqual(self.new_dests(), [])
        self.assertIn("this PC", [p.dest for p in self.svc.pairs.values()])   # kept, and in Activity
        # but not: a device on the network, docker-proxy going out, a name that answers "this PC"
        self.svc.record(now, conn(host="", ip="172.30.0.9"), "allow")
        self.svc.record(now, conn(path=nw.DOCKER_PROXY, host="", ip="9.9.9.9"), "allow")
        self.svc.record(now, conn(host="rebind.example.net", ip="127.0.0.1"), "allow")
        self.assertEqual(self.new_dests(), [nw.dest_of("", "172.30.0.9"), "9.9.9.0/24", "example.net"])

    def test_an_odd_program_is_flagged_even_for_this_pc(self):
        self.svc.warn = lambda app, pair: None
        self.svc.record(time.time(), conn(path="/tmp/x", host="", ip="127.0.0.1"), "allow")
        self.assertEqual(self.new_dests(), ["this PC"])

    def play(self, *addresses, host=""):
        for ip in addresses:
            self.svc.record(time.time(), conn(path="/opt/game/game", host=host, ip=ip, port=15000), "allow")

    def test_a_games_servers_stop_being_new(self):
        self.svc.warn = lambda app, pair: None
        self.svc.feeds.owner = lambda ip: ("Elsewhere", 2) if ip.startswith("9.") else ("Cloud", 1)
        servers = ["8.8.%d.1" % i for i in range(1, 8)]
        self.play(*servers[:4])
        self.assertEqual(len(self.new_dests()), 4)      # not an app you allowed: every one shows
        self.svc.trust_pair(list(self.svc.pairs_by_id)[-1])
        self.play(*servers[4:])
        self.assertEqual(len(self.new_dests()), 3)      # the fourth you trusted, the rest are normal
        self.play("9.9.9.9")                            # another network: new
        self.play("8.8.100.1", host="site.example.net") # one with a name: new
        self.svc.feeds.listed = lambda host, ip: "spamhaus" if ip == "8.8.200.1" else ""
        self.play("8.8.200.1")                          # a known-bad one: flagged
        self.assertEqual(self.new_dests(),
                         ["8.8.1.0/24", "8.8.2.0/24", "8.8.200.0/24", "8.8.3.0/24", "9.9.9.0/24", "example.net"])
        self.play("8.8.201.1")                          # and now this network isn't waved through any more
        self.assertIn("8.8.201.0/24", self.new_dests())

    def test_a_blocked_server_ends_it_too(self):
        self.svc.feeds.owner = lambda ip: ("Cloud", 1)
        self.play("8.8.1.1", "8.8.2.1", "8.8.3.1")
        game = self.app("game")
        self.svc.approve(game)
        self.assertEqual(self.svc.block(game.id, "8.8.2.0/24"), "")
        self.play("8.8.4.1")
        self.assertIn("8.8.4.0/24", self.new_dests())

    def test_tidying_clears_what_would_not_be_new_today(self):
        self.svc.feeds.owner = lambda ip: ("Cloud", 1)
        self.play("8.8.1.1", "8.8.2.1", "8.8.3.1", "8.8.4.1", "8.8.5.1")
        self.svc.record(time.time(), conn(host="", ip="127.0.0.1"), "allow")
        local = self.svc.pairs[(self.app("curl").id, "this PC")]
        local.state = "new"                             # stored by an earlier version
        self.svc.approve(self.app("game"))
        self.assertEqual(self.svc.tidy_new(time.time()), 3)
        self.assertEqual(self.new_dests(), ["8.8.1.0/24", "8.8.2.0/24", "8.8.3.0/24"])

    def test_older_database_learns_what_you_trusted(self):
        self.svc.db.close()
        path = os.path.join(self.tmp.name, "old.db")
        adb = HOMEDIR + "/Android/Sdk/platform-tools/adb"
        db = sqlite3.connect(path)
        db.executescript("""
            CREATE TABLE apps(id INTEGER PRIMARY KEY, key TEXT UNIQUE NOT NULL, name TEXT NOT NULL, path TEXT NOT NULL,
              uid INTEGER, first_seen INTEGER, last_seen INTEGER, hits INTEGER DEFAULT 0, trust_all INTEGER DEFAULT 0,
              container TEXT DEFAULT '');
            CREATE TABLE pairs(id INTEGER PRIMARY KEY, app_id INTEGER NOT NULL, dest TEXT NOT NULL,
              first_seen INTEGER, last_seen INTEGER, hits INTEGER DEFAULT 0, host TEXT, ip TEXT, port INTEGER, proto TEXT,
              state TEXT NOT NULL, reviewed INTEGER DEFAULT 0, odd TEXT DEFAULT '', listed TEXT DEFAULT '',
              UNIQUE(app_id, dest));""")
        db.execute("INSERT INTO apps(id,key,name,path,uid,first_seen,last_seen) VALUES(1,?,'adb',?,1000,1,1)", (adb, adb))
        db.execute("INSERT INTO apps(id,key,name,path,uid,first_seen,last_seen) VALUES(2,'/usr/bin/gh','gh','/usr/bin/gh',1000,1,1)")
        db.execute("INSERT INTO pairs(app_id,dest,first_seen,last_seen,state,reviewed) VALUES(1,'this PC',1,1,'trusted',1)")
        db.execute("INSERT INTO pairs(app_id,dest,first_seen,last_seen,state,reviewed) VALUES(2,'github.com',1,1,'known',0)")
        db.commit()
        db.close()
        nw.DB_PATH = path
        self.svc = nw.Netwatch(PB)
        self.assertEqual((self.svc.apps[adb].approved, self.svc.apps[adb].folder), ("you", os.path.dirname(adb)))
        self.assertEqual((self.svc.apps["/usr/bin/gh"].approved, self.svc.apps["/usr/bin/gh"].folder), ("", ""))


class OnlineUpgrade(unittest.TestCase):
    def test_older_database_works_out_who_has_been_online(self):
        with tempfile.TemporaryDirectory() as tmp:
            saved, nw.DB_PATH = nw.DB_PATH, os.path.join(tmp, "t.db")
            svc = None
            try:
                nw.Netwatch(PB).db.close()
                db = sqlite3.connect(nw.DB_PATH)
                db.execute("ALTER TABLE apps DROP COLUMN online")   # as version 1.0.1 made it
                for i, (name, anywhere) in enumerate((("local", 0), ("nearby", 0), ("out", 0), ("both", 0),
                                                      ("forgotten", 0), ("browser", 1)), 1):
                    db.execute("INSERT INTO apps(id,key,name,path,uid,first_seen,last_seen,trust_all)"
                               " VALUES(?,?,?,?,1000,1,?,?)", (i, "/opt/" + name, name, "/opt/" + name, time.time(), anywhere))
                for app, dest, host, ip in ((1, "this PC", None, None), (2, "224.0.0.0/24", "", "224.0.0.251"),
                                            (3, "example.net", "cdn.example.net", "203.0.113.9"),
                                            (4, "this PC", "", "127.0.0.1"), (4, "example.net", "example.net", "")):
                    db.execute("INSERT INTO pairs(app_id,dest,first_seen,last_seen,host,ip,state)"
                               " VALUES(?,?,1,?,?,?,'known')", (app, dest, time.time(), host, ip))
                db.commit()
                db.close()
                for _ in range(2):   # worked out once, and kept without waiting for a flush
                    svc = nw.Netwatch(PB)
                    self.assertEqual({a.name: a.online for a in svc.apps.values()},
                                     {"local": 0, "nearby": 0, "out": 1, "both": 1, "forgotten": 1, "browser": 1})
                    svc.db.close()
            finally:
                nw.DB_PATH = saved


def urllib_error():
    import urllib.error
    return urllib.error.URLError("offline")


if __name__ == "__main__":
    unittest.main(verbosity=2)

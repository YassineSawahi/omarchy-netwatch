#!/usr/bin/env python3
"""Tests for backend/opensnitch_setup.py, on copies in a temporary folder.
Run: /usr/bin/python3 -I tests/test_setup.py"""

import contextlib
import copy
import importlib.util
import io
import json
import os
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("opensnitch_setup", os.path.join(HERE, "..", "backend", "opensnitch_setup.py"))
setup = importlib.util.module_from_spec(spec)
spec.loader.exec_module(setup)

CONFIG = {
    "Server": {"Address": "unix:///tmp/osui.sock", "LogFile": "/var/log/opensnitchd.log"},
    "DefaultAction": "allow",
    "InterceptUnknown": False,
    "Firewall": "nftables",
}

FIREWALL = {
    "Enabled": True,
    "Version": 1,
    "SystemRules": [
        {"Rule": {"Table": "mangle", "Chain": "OUTPUT", "Enabled": False}},
        {"Rule": None, "Chains": [
            {"Name": "forward", "Table": "filter", "Family": "inet", "Hook": "forward", "Rules": []},
            {"Name": "input", "Table": "filter", "Family": "inet", "Hook": "input",
             "Rules": [{"Description": "someone else's", "Target": "accept"}]},
            {"Name": "forward", "Table": "mangle", "Family": "inet", "Hook": "forward",
             "Rules": [{"Description": "theirs too", "Target": "accept"}]},
        ]},
    ],
}


class Setup(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        etc = self.tmp.name
        self.saved = {k: getattr(setup, k) for k in ("ETC", "CONFIG", "FIREWALL", "RULES", "CHANGES", "systemctl")}
        setup.ETC, setup.CONFIG = etc, os.path.join(etc, "default-config.json")
        setup.FIREWALL, setup.RULES = os.path.join(etc, "system-fw.json"), os.path.join(etc, "rules")
        setup.CHANGES = os.path.join(etc, "netwatch-changes.json")
        os.mkdir(setup.RULES)
        self.calls = []
        setup.systemctl = lambda *a: self.calls.append(a)
        for path, data in ((setup.CONFIG, CONFIG), (setup.FIREWALL, FIREWALL)):
            with open(path, "w") as f:
                json.dump(data, f)
        self.env = dict(os.environ)
        os.environ.pop("SUDO_UID", None)
        os.environ["PKEXEC_UID"] = str(os.getuid() or 1000)

    def tearDown(self):
        for k, v in self.saved.items():
            setattr(setup, k, v)
        os.environ.clear()
        os.environ.update(self.env)
        self.tmp.cleanup()

    def read(self, path):
        with open(path) as f:
            return json.load(f)

    def edit(self, path, change):
        data = self.read(path)
        change(data)
        with open(path, "w") as f:
            json.dump(data, f)

    def restore(self):
        """-> what it printed"""
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            setup.restore()
        return out.getvalue()

    def as_1_0_0_left_it(self, docker=True, config=None):
        """Version 1.0.0 copied the files and noted nothing."""
        before = dict(copy.deepcopy(CONFIG), **(config or {}))
        with open(setup.CONFIG, "w") as f:
            json.dump(before, f)
        setup.apply(docker=docker)
        os.unlink(setup.CHANGES)
        return before

    def forward_rules(self):
        return setup.forward_chain(self.read(setup.FIREWALL))["Rules"]

    def test_apply_points_opensnitch_at_netwatch(self):
        setup.apply(docker=False)
        config = self.read(setup.CONFIG)
        uid = int(os.environ["PKEXEC_UID"])
        self.assertEqual(config["Server"]["Address"],
                         "unix:///run/user/%d/io.github.yassinesawahi.netwatch/osui.sock" % uid)
        self.assertEqual(config["Server"]["LogFile"], "/var/log/opensnitchd.log")
        self.assertEqual(config["DefaultAction"], "allow")
        self.assertFalse(config["InterceptUnknown"])
        self.assertEqual(self.forward_rules(), [])
        self.assertEqual(self.read(setup.CONFIG + setup.ORIG), CONFIG)
        self.assertEqual(self.calls, [("enable", "opensnitchd.service"), ("restart", "opensnitchd.service")])

    def test_docker_rules_added_once_and_others_kept(self):
        setup.apply(docker=True)
        setup.apply(docker=True)
        rules = self.forward_rules()
        self.assertEqual(len(rules), 2)
        self.assertTrue(all(r["Description"].startswith("netwatch: ") for r in rules))
        self.assertEqual([r["Expressions"][0]["Statement"]["Values"][0]["Key"] for r in rules], ["br-*", "docker0"])
        self.assertTrue(self.read(setup.CONFIG)["InterceptUnknown"])
        fw = self.read(setup.FIREWALL)
        chains = fw["SystemRules"][1]["Chains"]
        self.assertEqual(chains[1]["Rules"], [{"Description": "someone else's", "Target": "accept"}])
        self.assertEqual(chains[2]["Rules"], [{"Description": "theirs too", "Target": "accept"}])
        self.assertEqual(self.read(setup.FIREWALL + setup.ORIG), FIREWALL)   # the first original, not the second run's

    def test_apply_without_docker_takes_the_rules_away(self):
        setup.apply(docker=True)
        setup.apply(docker=False)
        self.assertEqual(self.forward_rules(), [])

    def test_install_then_uninstall_leaves_no_trace(self):
        for docker in (True, False):
            for config in ({}, {"DefaultAction": "deny"}, {"InterceptUnknown": True}):
                before = dict(copy.deepcopy(CONFIG), **config)
                with open(setup.CONFIG, "w") as f:
                    json.dump(before, f)
                setup.apply(docker=docker)
                setup.apply(docker=docker)   # updating runs it again
                for name in ("netwatch-block-3.json", "netwatch-hold-9.json", "allow-firefox.json",
                             "netwatch-of-mine.json"):
                    open(os.path.join(setup.RULES, name), "w").close()
                said = self.restore()
                self.assertNotIn("Left as it is", said)
                self.assertEqual(self.read(setup.CONFIG), before)
                self.assertEqual(self.read(setup.FIREWALL), FIREWALL)
                self.assertEqual(sorted(os.listdir(setup.RULES)), ["allow-firefox.json", "netwatch-of-mine.json"])
                self.assertEqual(sorted(os.listdir(setup.ETC)), ["default-config.json", "rules", "system-fw.json"])

    def test_a_setting_that_was_missing_is_missing_again(self):
        bare = {"Firewall": "nftables"}
        with open(setup.CONFIG, "w") as f:
            json.dump(bare, f)
        setup.apply(docker=True)
        self.restore()
        self.assertEqual(self.read(setup.CONFIG), dict(bare, Server={}))

    def test_later_edits_survive_uninstalling(self):
        setup.apply(docker=True)
        mine = {"Description": "let the NAS through", "Target": "accept"}
        self.edit(setup.CONFIG, lambda c: c.update(Firewall="iptables", LogLevel=2))

        def add(fw):
            setup.forward_chain(fw)["Rules"].append(mine)
            fw["SystemRules"][1]["Chains"][1]["Rules"].append(mine)
        self.edit(setup.FIREWALL, add)
        said = self.restore()
        self.assertNotIn("Left as it is", said)
        self.assertEqual(self.read(setup.CONFIG), dict(CONFIG, Firewall="iptables", LogLevel=2))
        self.assertEqual(self.forward_rules(), [mine])
        self.assertEqual(self.read(setup.FIREWALL)["SystemRules"][1]["Chains"][1]["Rules"],
                         [{"Description": "someone else's", "Target": "accept"}, mine])

    def test_a_setting_changed_since_is_kept_and_reported(self):
        with open(setup.CONFIG, "w") as f:
            json.dump(dict(CONFIG, DefaultAction="deny"), f)
        setup.apply(docker=True)
        self.edit(setup.CONFIG, lambda c: c["Server"].update(Address="unix:///tmp/another-ui.sock"))
        self.edit(setup.CONFIG, lambda c: c.update(DefaultAction="reject"))
        said = self.restore()
        config = self.read(setup.CONFIG)
        self.assertEqual(config["Server"]["Address"], "unix:///tmp/another-ui.sock")
        self.assertEqual(config["DefaultAction"], "reject")
        self.assertFalse(config["InterceptUnknown"])   # still ours: put back
        self.assertIn('DefaultAction was changed to "reject" since; it was "deny" before', said)
        self.assertIn("Server.Address was changed", said)
        # what it all was before is kept for you, under a name a later install doesn't go by
        self.assertIn(setup.CONFIG + setup.KEPT, said)
        self.assertEqual(self.read(setup.CONFIG + setup.KEPT)["DefaultAction"], "deny")
        self.assertFalse(os.path.exists(setup.CONFIG + setup.ORIG))
        self.assertFalse(os.path.exists(setup.CHANGES))

    def test_what_you_set_yourself_is_not_ours_to_undo(self):
        setup.apply(docker=False)
        self.edit(setup.CONFIG, lambda c: c.update(InterceptUnknown=True))
        setup.apply(docker=True)   # wants it on too, and finds it on
        self.assertNotIn("InterceptUnknown", self.read(setup.CHANGES)["settings"])
        self.assertNotIn("Left as it is", self.restore())
        self.assertTrue(self.read(setup.CONFIG)["InterceptUnknown"])

    def test_installing_again_over_your_change_undoes_to_your_change(self):
        with open(setup.CONFIG, "w") as f:
            json.dump(dict(CONFIG, DefaultAction="deny"), f)
        setup.apply(docker=False)
        self.edit(setup.CONFIG, lambda c: c.update(DefaultAction="reject"))
        setup.apply(docker=False)
        self.assertEqual(self.read(setup.CONFIG)["DefaultAction"], "allow")
        self.restore()
        self.assertEqual(self.read(setup.CONFIG)["DefaultAction"], "reject")

    def test_our_firewall_rule_edited_since_is_kept_and_reported(self):
        setup.apply(docker=True)

        def change(fw):
            rules = setup.forward_chain(fw)["Rules"]
            rules[0]["TargetParameters"] = "num 1"
            rules[1].update(UUID="7d7394e1", Enabled=False, Position="4")   # OpenSnitch's own fields, and switched off
        self.edit(setup.FIREWALL, change)
        setup.apply(docker=True)   # an update leaves it alone too
        self.assertEqual([r["TargetParameters"] for r in self.forward_rules()], ["num 1", "num 0"])
        said = self.restore()
        self.assertEqual([r["TargetParameters"] for r in self.forward_rules()], ["num 1"])
        self.assertIn("was edited since", said)

    def test_without_docker_gives_intercept_unknown_back(self):
        setup.apply(docker=True)
        setup.apply(docker=False)
        self.assertFalse(self.read(setup.CONFIG)["InterceptUnknown"])
        self.assertNotIn("InterceptUnknown", self.read(setup.CHANGES)["settings"])

    def test_uninstalling_after_1_0_0(self):
        before = self.as_1_0_0_left_it(config={"DefaultAction": "deny"})
        mine = {"Description": "let the NAS through", "Target": "accept"}
        self.edit(setup.FIREWALL, lambda fw: setup.forward_chain(fw)["Rules"].append(mine))
        self.edit(setup.CONFIG, lambda c: c.update(LogLevel=2))
        self.assertNotIn("Left as it is", self.restore())
        self.assertEqual(self.read(setup.CONFIG), dict(before, LogLevel=2))
        self.assertEqual(self.forward_rules(), [mine])

    def test_updating_from_1_0_0_then_uninstalling(self):
        before = self.as_1_0_0_left_it(config={"DefaultAction": "deny"})
        setup.apply(docker=True)
        self.assertNotIn("Left as it is", self.restore())
        self.assertEqual(self.read(setup.CONFIG), before)
        self.assertEqual(self.read(setup.FIREWALL), FIREWALL)

    def test_1_0_0_when_it_is_not_known_who_turned_it_on(self):
        self.as_1_0_0_left_it(docker=False)
        self.edit(setup.CONFIG, lambda c: c.update(InterceptUnknown=True))
        said = self.restore()
        self.assertTrue(self.read(setup.CONFIG)["InterceptUnknown"])
        self.assertIn("InterceptUnknown is true and was false before", said)

    def test_restore_without_any_record_still_takes_docker_rules_out(self):
        setup.apply(docker=True)
        os.unlink(setup.CHANGES)
        os.unlink(setup.CONFIG + setup.ORIG)
        self.restore()
        self.assertEqual(self.forward_rules(), [])

    def test_a_broken_file_stops_it_before_anything_is_written(self):
        setup.apply(docker=True)
        config = self.read(setup.CONFIG)
        with open(setup.FIREWALL, "w") as f:
            f.write("{ half")
        with self.assertRaises(SystemExit) as stopped:
            setup.restore()
        self.assertIn("nothing was changed", str(stopped.exception))
        self.assertEqual(self.read(setup.CONFIG), config)
        self.assertTrue(os.path.exists(setup.CHANGES))

    def test_who_asked(self):
        os.environ.pop("PKEXEC_UID")
        with self.assertRaises(SystemExit):
            setup.caller_uid()
        os.environ["SUDO_UID"] = "0"
        with self.assertRaises(SystemExit):
            setup.caller_uid()
        os.environ["SUDO_UID"] = str(os.getuid())
        self.assertEqual(setup.caller_uid(), os.getuid())

    def test_written_whole_with_the_same_mode(self):
        os.chmod(setup.CONFIG, 0o640)
        setup.apply(docker=False)
        self.assertEqual(os.stat(setup.CONFIG).st_mode & 0o777, 0o640)
        self.assertEqual([n for n in os.listdir(self.tmp.name) if n.startswith(".netwatch-")], [])


if __name__ == "__main__":
    unittest.main(verbosity=1)

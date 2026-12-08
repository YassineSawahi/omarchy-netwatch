#!/usr/bin/env python3
"""Tests for backend/opensnitch_setup.py, on copies in a temporary folder.
Run: /usr/bin/python3 -I tests/test_setup.py"""

import importlib.util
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
        self.saved = {k: getattr(setup, k) for k in ("ETC", "CONFIG", "FIREWALL", "RULES", "systemctl")}
        setup.ETC, setup.CONFIG = etc, os.path.join(etc, "default-config.json")
        setup.FIREWALL, setup.RULES = os.path.join(etc, "system-fw.json"), os.path.join(etc, "rules")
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

    def test_restore_puts_originals_back_and_deletes_its_rules(self):
        setup.apply(docker=True)
        for name in ("netwatch-block-3.json", "netwatch-hold-9.json", "allow-firefox.json"):
            open(os.path.join(setup.RULES, name), "w").close()
        setup.restore()
        self.assertEqual(self.read(setup.CONFIG), CONFIG)
        self.assertEqual(self.read(setup.FIREWALL), FIREWALL)
        self.assertEqual(os.listdir(setup.RULES), ["allow-firefox.json"])
        self.assertFalse(os.path.exists(setup.CONFIG + setup.ORIG))

    def test_restore_without_backup_still_takes_docker_rules_out(self):
        setup.apply(docker=True)
        os.unlink(setup.FIREWALL + setup.ORIG)
        setup.restore()
        self.assertEqual(self.forward_rules(), [])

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

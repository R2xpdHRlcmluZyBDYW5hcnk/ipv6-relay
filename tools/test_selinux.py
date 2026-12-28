#!/usr/bin/python3
"""Check every assignment of three interfaces to absent, downstream and upstream."""
from itertools import product
from pathlib import Path
import json
import re
import runpy
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "selinux/render.py"
POLICY = runpy.run_path(str(SCRIPT))
RULES = POLICY["proxy_rules"]
LABEL = POLICY["SYSCTL"]
FAMILY = POLICY["FAMILY"]


class PolicyTests(unittest.TestCase):
    def test_interface_matrix(self):
        names = ("vlan.100", "enp2s0", "br-lan")
        for roles in product((None, False, True), repeat=len(names)):
            interfaces = {}
            wanted = {}
            for i, (dev, master) in enumerate(zip(names, roles)):
                if master is None:
                    continue
                interfaces[str(i)] = dict(ifname=dev, master=master)
                if FAMILY == 4:
                    wanted[f"/sys/net/ipv4/conf/{dev}/proxy_arp"] = LABEL
                    wanted[f"/sys/net/ipv4/conf/{dev}/proxy_arp_pvlan"] = "sysctl_net_t"
                    if master:
                        wanted[f"/sys/net/ipv4/neigh/{dev}/proxy_delay"] = LABEL
                else:
                    wanted[f"/sys/net/ipv6/conf/{dev}/proxy_ndp"] = LABEL
            if not interfaces:
                with self.assertRaises(ValueError):
                    RULES(interfaces, "example_t")
                continue
            rules = RULES(interfaces, "example_t")
            entries = re.findall(r'genfscon proc "([^"]+)" file \(system_u object_r (\w+)', rules)
            self.assertEqual(dict(entries), wanted)
            self.assertEqual(len(entries), len(wanted))
            self.assertEqual([l for l in rules.splitlines() if l.startswith("(allow ")],
                             [f"(allow example_t {LABEL} (file (getattr open read write)))"])
            self.assertEqual(RULES(dict(reversed(list(interfaces.items()))), "example_t"), rules)

    def test_invalid_input(self):
        for dev in ("", ".", "..", "all", "default", "a"*16, "if/eth", "a b", 'x")', None):
            with self.assertRaises(ValueError):
                RULES({"x": {"ifname": dev}}, "example_t")
        for row in (None, {}, {"ifname": "lan", "master": "false"}):
            with self.assertRaises(ValueError):
                RULES({"a": row}, "example_t")
        with self.assertRaises(ValueError):
            RULES({"x": {"ifname": "eth0"}, "y": {"ifname": "eth0"}}, "example_t")
        with self.assertRaises(ValueError):
            RULES({"x": {"ifname": "eth0"}}, 'domain_t)(allow')

    def test_cli(self):
        config = ROOT / "config.json.example"
        argv = [sys.executable, "-I", str(SCRIPT), str(config)]
        settings = json.loads(config.read_text())["interfaces"]
        self.assertEqual(subprocess.check_output(argv, text=True),
                         (SCRIPT.parent / "service.cil").read_text()
                         + RULES(settings, POLICY["DOMAIN"]))
        self.assertEqual(subprocess.check_output(argv + ["--existing-domain", "example_t"],
                                                 text=True), RULES(settings, "example_t"))
        with tempfile.TemporaryDirectory() as dirname:
            invalid = Path(dirname) / "invalid.json"
            invalid.write_text('{"interfaces":{"x":{"ifname":"bad/port"}}}')
            result = subprocess.run([*argv[:-1], str(invalid)], capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(result.stdout)


if __name__ == "__main__":
    unittest.main()

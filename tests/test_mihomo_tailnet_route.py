"""Tests for the Tailnet exit-node steering script (no root, no network)."""

import unittest

import mihomo_tailnet_route as route


class FakeRunner:
    def __init__(self, responses=None):
        self.calls = []
        self.responses = responses or {}

    def __call__(self, argv, input_text=None):
        self.calls.append((list(argv), input_text))
        joined = " ".join(argv)
        for pattern, (rc, out) in self.responses.items():
            if pattern in joined:
                return rc, out, ""
        return 0, "", ""

    def joined_calls(self):
        return [" ".join(argv) for argv, _ in self.calls]


class PlanTests(unittest.TestCase):
    def test_v4_script_marks_only_tailnet_ingress(self):
        script = route.nft_script("ip")
        self.assertIn('iifname "tailscale0"', script)
        self.assertIn("ip saddr 100.64.0.0/10", script)
        self.assertIn("mark set 0x10000", script)
        self.assertIn("10.0.0.0/8", script)
        # Exclusion (return) must come before the mark rule.
        self.assertLess(script.index("counter return"), script.index("mark set"))

    def test_v6_script_uses_tailnet_prefix_and_excludes_ula(self):
        script = route.nft_script("ip6")
        self.assertIn("fd7a:115c:a1e0::/48", script)
        self.assertIn("fc00::/7", script)
        self.assertIn("mark set 0x10000", script)

    def test_constants_avoid_tailscale_priority_range(self):
        self.assertLess(route.RULE_PRIO, 5200)
        self.assertNotEqual(route.RULE_PRIO, 5270)
        self.assertNotEqual(route.MARK, "0x80000")
        self.assertEqual(route.TABLE_ID, 2022)


class ApplyTests(unittest.TestCase):
    def test_apply_adds_missing_rules_and_routes(self):
        runner = FakeRunner({"rule show": (0, ""), "list table": (1, "")})
        applied, changes = route.apply(runner)
        self.assertTrue(applied)
        joined = runner.joined_calls()
        self.assertTrue(any(c.startswith("ip rule add prio 5100") for c in joined), joined)
        self.assertTrue(any(c.startswith("ip -6 rule add prio 5100") for c in joined), joined)
        self.assertTrue(any("route replace default dev mihomo table 2022" in c for c in joined), joined)
        self.assertTrue(any(c.startswith("nft -f") for c in joined), joined)
        self.assertTrue(changes)

    def test_apply_skips_existing_rules(self):
        runner = FakeRunner(
            {
                "rule show": (0, "5100:\tfrom all fwmark 0x10000 lookup 2022\n"),
                "list table": (0, "table ip mihomo_tailnet {}"),
            }
        )
        applied, _changes = route.apply(runner)
        self.assertTrue(applied)
        joined = runner.joined_calls()
        self.assertFalse(any("rule add prio 5100" in c for c in joined), joined)
        self.assertFalse(any(c.startswith("nft -f") for c in joined), joined)

    def test_apply_missing_device_is_noop(self):
        runner = FakeRunner({"link show": (1, "")})
        applied, changes = route.apply(runner)
        self.assertFalse(applied)
        self.assertEqual(changes, ["device-missing"])
        joined = runner.joined_calls()
        self.assertFalse(any("nft" in c or "route replace" in c for c in joined), joined)


class RemoveTests(unittest.TestCase):
    def test_remove_deletes_rules_routes_and_tables(self):
        runner = FakeRunner()
        route.remove(runner)
        joined = runner.joined_calls()
        self.assertTrue(any(c.startswith("ip rule del prio 5100") for c in joined), joined)
        self.assertTrue(any(c.startswith("ip -6 rule del prio 5100") for c in joined), joined)
        self.assertTrue(any("route flush table 2022" in c for c in joined), joined)
        self.assertTrue(any(c.startswith("nft delete table ip") for c in joined), joined)
        self.assertTrue(any(c.startswith("nft delete table ip6") for c in joined), joined)


if __name__ == "__main__":
    unittest.main()

"""Tests for IPv6 plumbing in the generated mihomo configuration."""

import sys
import unittest
from unittest.mock import patch

import proxy_converter


class Ipv6ConfigTests(unittest.TestCase):
    def test_ipv6_disabled_by_default(self):
        config = proxy_converter.ConfigGenerator().generate_clash_config([])
        self.assertFalse(config["ipv6"])
        self.assertFalse(config["dns"]["ipv6"])
        self.assertNotIn("inet6-address", config["tun"])

    def test_ipv6_enabled_sets_top_dns_and_tun_fields(self):
        generator = proxy_converter.ConfigGenerator(ipv6_enabled=True, tun_enabled=True)
        config = generator.generate_clash_config([])
        self.assertTrue(config["ipv6"])
        self.assertTrue(config["dns"]["ipv6"])
        self.assertEqual(config["tun"]["inet6-address"], ["fdfe:dcba:9876::1/126"])
        self.assertTrue(config["tun"]["enable"])
        self.assertFalse(config["tun"]["auto-route"])
        self.assertFalse(config["tun"]["auto-redirect"])

    def test_cli_ipv6_flag_reaches_run(self):
        with patch.object(proxy_converter, "run", return_value=0) as mock_run:
            with patch.object(sys, "argv", ["prog", "--ipv6", "--tun"]):
                with self.assertRaises(SystemExit) as ctx:
                    proxy_converter.main()
        self.assertEqual(ctx.exception.code, 0)
        self.assertTrue(mock_run.call_args.kwargs["ipv6_enabled"])
        self.assertTrue(mock_run.call_args.kwargs["tun_enabled"])


if __name__ == "__main__":
    unittest.main()

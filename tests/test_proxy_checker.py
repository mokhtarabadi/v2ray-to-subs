"""Unit tests for the credential-free AI Studio proxy checker.

These tests avoid live network access. HTTP calls are simulated with a small
fake opener injected through the opener_factory parameter, so the scoring and
selection logic can be verified deterministically.
"""

import io
import json
import os
import tempfile
import unittest
from urllib.error import HTTPError, URLError

import yaml

import proxy_checker


class FakeResponse:
    def __init__(self, status, body=b""):
        self.status = status
        self.body = body

    def read(self, amt=None):
        if amt is None:
            return self.body
        return self.body[:amt]

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class FakeOpener:
    def __init__(self, response=None, error=None):
        self.response = response
        self.error = error
        self.request = None
        self.timeout = None

    def open(self, request, timeout=None):
        self.request = request
        self.timeout = timeout
        if self.error:
            raise self.error
        return self.response


class GoogleApiProbeTests(unittest.TestCase):
    def test_google_api_ok_accepts_400(self):
        self.assertTrue(proxy_checker.google_api_ok(400))

    def test_google_api_ok_rejects_403(self):
        self.assertFalse(proxy_checker.google_api_ok(403))

    def test_google_api_ok_rejects_500(self):
        self.assertFalse(proxy_checker.google_api_ok(500))

    def test_google_api_ok_rejects_timeout_zero(self):
        self.assertFalse(proxy_checker.google_api_ok(0))


class CountryGateTests(unittest.TestCase):
    def test_trace_country_parses_loc(self):
        self.assertEqual(proxy_checker.trace_country("ip=1.2.3.4\nloc=DE\n"), "DE")

    def test_trace_country_missing_returns_none(self):
        self.assertIsNone(proxy_checker.trace_country("ip=1.2.3.4\n"))

    def test_is_blocked_country_default_set(self):
        self.assertTrue(proxy_checker.is_blocked_country("IR"))
        self.assertFalse(proxy_checker.is_blocked_country("DE"))

    def test_is_blocked_country_custom_set(self):
        blocked = {"US"}
        self.assertTrue(proxy_checker.is_blocked_country("US", blocked))
        self.assertFalse(proxy_checker.is_blocked_country("DE", blocked))


class IpFlagsTests(unittest.TestCase):
    def test_ip_flags_ok_residential_passes(self):
        data = {"status": "success", "hosting": False, "proxy": False, "mobile": False}
        ok, reason = proxy_checker.ip_flags_ok(data)
        self.assertTrue(ok)
        self.assertEqual(reason, "")

    def test_ip_flags_ok_hosting_rejected(self):
        data = {"status": "success", "hosting": True, "proxy": False, "mobile": False}
        ok, reason = proxy_checker.ip_flags_ok(data)
        self.assertFalse(ok)
        self.assertIn("hosting", reason)

    def test_ip_flags_ok_proxy_rejected(self):
        data = {"status": "success", "hosting": False, "proxy": True, "mobile": False}
        ok, reason = proxy_checker.ip_flags_ok(data)
        self.assertFalse(ok)
        self.assertIn("proxy", reason)

    def test_ip_flags_ok_mobile_rejected_by_default(self):
        data = {"status": "success", "hosting": False, "proxy": False, "mobile": True}
        ok, _ = proxy_checker.ip_flags_ok(data)
        self.assertFalse(ok)

    def test_ip_flags_ok_mobile_allowed_when_configured(self):
        data = {"status": "success", "hosting": False, "proxy": False, "mobile": True}
        ok, _ = proxy_checker.ip_flags_ok(data, allow_mobile=True)
        self.assertTrue(ok)

    def test_ip_flags_ok_failed_status_rejected(self):
        data = {"status": "fail", "hosting": False, "proxy": False, "mobile": False}
        ok, reason = proxy_checker.ip_flags_ok(data)
        self.assertFalse(ok)
        self.assertIn("status", reason)

    def test_ip_flags_ok_missing_fields_rejected(self):
        ok, reason = proxy_checker.ip_flags_ok({})
        self.assertFalse(ok)
        self.assertIn("status", reason)


class SelectionTests(unittest.TestCase):
    def test_select_best_picks_lowest_latency(self):
        candidates = [
            {"proxy": "slow", "port": 18000, "ok": True, "latency_ms": 800},
            {"proxy": "fast", "port": 18001, "ok": True, "latency_ms": 120},
        ]
        best = proxy_checker.select_best(candidates)
        self.assertEqual(best["proxy"], "fast")

    def test_select_best_ignores_failed_nodes(self):
        candidates = [
            {"proxy": "dead", "port": 18000, "ok": False, "latency_ms": 1},
            {"proxy": "live", "port": 18001, "ok": True, "latency_ms": 900},
        ]
        best = proxy_checker.select_best(candidates)
        self.assertEqual(best["proxy"], "live")

    def test_select_best_empty_returns_none(self):
        self.assertIsNone(proxy_checker.select_best([]))


class ConfigLoadingTests(unittest.TestCase):
    def test_load_listeners_reads_config(self):
        config = {
            "mixed-port": 0,
            "listeners": [
                {"name": "pp1", "type": "mixed", "port": 18000, "proxy": "n0"}
            ],
        }
        fd, path = tempfile.mkstemp(suffix=".yaml")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                yaml.safe_dump(config, handle)
            listeners = proxy_checker.load_listeners(path)
            self.assertEqual(len(listeners), 1)
            self.assertEqual(listeners[0]["proxy"], "n0")
        finally:
            os.unlink(path)

    def test_load_listeners_missing_file_returns_empty(self):
        self.assertEqual(proxy_checker.load_listeners("/nonexistent/config.yaml"), [])

    def test_load_listeners_without_key_returns_empty(self):
        fd, path = tempfile.mkstemp(suffix=".yaml")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                yaml.safe_dump({"mixed-port": 0}, handle)
            self.assertEqual(proxy_checker.load_listeners(path), [])
        finally:
            os.unlink(path)


class ProbeTests(unittest.TestCase):
    def test_probe_url_returns_status_and_body(self):
        opener = FakeOpener(FakeResponse(400, b"API key not valid"))
        status, body, latency = proxy_checker.probe_url(
            "https://example.invalid",
            18000,
            timeout=1,
            opener_factory=lambda proxies: opener,
        )
        self.assertEqual(status, 400)
        self.assertIn("API key", body)
        self.assertGreaterEqual(latency, 0)

    def test_probe_url_error_returns_zero(self):
        opener = FakeOpener(error=URLError("timeout"))
        status, body, latency = proxy_checker.probe_url(
            "https://example.invalid",
            18000,
            timeout=1,
            opener_factory=lambda proxies: opener,
        )
        self.assertEqual(status, 0)
        self.assertEqual(body, "")
        self.assertGreaterEqual(latency, 0)


class ApiSelectionTests(unittest.TestCase):
    def test_select_node_sends_put_with_name(self):
        opener = FakeOpener(FakeResponse(204))
        ok = proxy_checker.select_node(
            "http://127.0.0.1:9090",
            "",
            "node-a",
            opener_factory=lambda: opener,
        )
        self.assertTrue(ok)
        self.assertEqual(opener.request.get_method(), "PUT")
        self.assertEqual(json.loads(opener.request.data.decode("utf-8")), {"name": "node-a"})

    def test_select_node_adds_auth_header_when_secret_set(self):
        opener = FakeOpener(FakeResponse(204))
        proxy_checker.select_node(
            "http://127.0.0.1:9090",
            "secret",
            "node-b",
            opener_factory=lambda: opener,
        )
        self.assertEqual(opener.request.get_header("Authorization"), "Bearer secret")

    def test_select_node_error_returns_false(self):
        opener = FakeOpener(error=URLError("refused"))
        ok = proxy_checker.select_node(
            "http://127.0.0.1:9090",
            "",
            "node-c",
            opener_factory=lambda: opener,
        )
        self.assertFalse(ok)


class RoutingOpener:
    """Return a different fake response for each probe URL."""

    def __init__(self, responses):
        self.responses = responses

    def open(self, request, timeout=None):
        url = request.full_url
        if "generativelanguage" in url:
            return self.responses.get("google", FakeResponse(400, b"{}"))
        if "cloudflare" in url:
            return self.responses.get("trace", FakeResponse(200, b"loc=DE\n"))
        if "ip-api" in url:
            return self.responses.get(
                "ip",
                FakeResponse(
                    200,
                    b'{"status":"success","hosting":false,"proxy":false,"mobile":false}',
                ),
            )
        return FakeResponse(200, b"")


class ProbeHttpErrorTests(unittest.TestCase):
    def test_probe_url_http_400_returns_400(self):
        error = HTTPError("https://x", 400, "bad request", {}, io.BytesIO(b"nope"))
        opener = FakeOpener(error=error)
        status, body, latency = proxy_checker.probe_url(
            "https://example.invalid",
            18000,
            timeout=1,
            opener_factory=lambda proxies: opener,
        )
        self.assertEqual(status, 400)
        self.assertEqual(body, "nope")
        self.assertGreaterEqual(latency, 0)

    def test_probe_url_http_403_returns_403(self):
        error = HTTPError("https://x", 403, "forbidden", {}, io.BytesIO(b"blocked"))
        opener = FakeOpener(error=error)
        status, body, _latency = proxy_checker.probe_url(
            "https://example.invalid",
            18000,
            timeout=1,
            opener_factory=lambda proxies: opener,
        )
        self.assertEqual(status, 403)
        self.assertEqual(body, "blocked")


class CheckNodeTests(unittest.TestCase):
    def test_check_node_unknown_country_fails_closed(self):
        opener = RoutingOpener(
            {
                "trace": FakeResponse(200, b"ip=1.2.3.4\n"),
                "ip": FakeResponse(
                    200,
                    b'{"status":"success","hosting":false,"proxy":false,"mobile":false}',
                ),
            }
        )
        result = proxy_checker.check_node(
            {"port": 18000, "proxy": "n0"},
            samples=1,
            opener_factory=lambda proxies: opener,
        )
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "country-unknown")

    def test_check_node_google_403_returns_status_reason(self):
        error = HTTPError("https://x", 403, "forbidden", {}, io.BytesIO(b"blocked"))
        opener = FakeOpener(error=error)
        result = proxy_checker.check_node(
            {"port": 18000, "proxy": "n0"},
            samples=1,
            opener_factory=lambda proxies: opener,
        )
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "google-api-status-403")


class RobustnessTests(unittest.TestCase):
    def test_select_best_with_text_latency_does_not_raise(self):
        candidates = [{"proxy": "n0", "port": 18000, "ok": True, "latency_ms": "slow"}]
        best = proxy_checker.select_best(candidates)
        self.assertEqual(best["proxy"], "n0")

    def test_load_listeners_drops_non_integer_port(self):
        config = {
            "listeners": [
                {"name": "pp1", "type": "mixed", "port": 18000, "proxy": "ok"},
                {"name": "pp2", "type": "mixed", "port": "abc", "proxy": "bad"},
            ]
        }
        fd, path = tempfile.mkstemp(suffix=".yaml")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                yaml.safe_dump(config, handle)
            listeners = proxy_checker.load_listeners(path)
            self.assertEqual([item["proxy"] for item in listeners], ["ok"])
        finally:
            os.unlink(path)


class StrictCheckTests(unittest.TestCase):
    def test_strict_check_passes_when_all_statuses_match(self):
        endpoints = [
            {"name": "a", "url": "https://example.invalid/a", "expect": 200, "forbidden": []},
            {"name": "b", "url": "https://example.invalid/b", "expect": 204, "forbidden": []},
        ]
        class MultiOpener:
            def open(self, request, timeout=None):
                return FakeResponse(204 if request.full_url.endswith("/b") else 200, b"ok")
        ok, reason, details = proxy_checker.strict_check(
            18000, 1, opener_factory=lambda proxies: MultiOpener(), endpoints=endpoints
        )
        self.assertTrue(ok)
        self.assertEqual(reason, "")
        self.assertEqual(details["a"]["status"], 200)

    def test_strict_check_rejects_wrong_status(self):
        endpoints = [{"name": "a", "url": "https://example.invalid/a", "expect": 200, "forbidden": []}]
        opener = FakeOpener(FakeResponse(403, b"blocked"))
        ok, reason, _details = proxy_checker.strict_check(
            18000, 1, opener_factory=lambda proxies: opener, endpoints=endpoints
        )
        self.assertFalse(ok)
        self.assertEqual(reason, "strict-a-status-403")

    def test_strict_check_rejects_forbidden_body(self):
        endpoints = [{"name": "a", "url": "https://example.invalid/a", "expect": 200, "forbidden": ["currently supported in your country"]}]
        opener = FakeOpener(FakeResponse(200, b"Gemini isn't currently supported in your country"))
        ok, reason, _details = proxy_checker.strict_check(
            18000, 1, opener_factory=lambda proxies: opener, endpoints=endpoints
        )
        self.assertFalse(ok)
        self.assertEqual(reason, "strict-a-body")


class StateTests(unittest.TestCase):
    def test_load_state_missing_returns_empty(self):
        self.assertEqual(proxy_checker.load_state("/nonexistent/state.json"), {})

    def test_load_state_valid_returns_nodes(self):
        payload = {"nodes": {"k": {"proxy": "n0", "ok": True}}}
        fd, path = tempfile.mkstemp(suffix=".json")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(payload, handle)
            self.assertEqual(proxy_checker.load_state(path), {"k": {"proxy": "n0", "ok": True}})
        finally:
            os.unlink(path)

    def test_save_state_round_trips(self):
        fd, path = tempfile.mkstemp(suffix=".json")
        os.unlink(path)
        try:
            proxy_checker.save_state(path, {"k": {"proxy": "n0", "ok": True}})
            self.assertEqual(proxy_checker.load_state(path), {"k": {"proxy": "n0", "ok": True}})
            leftovers = [name for name in os.listdir(os.path.dirname(path)) if name.startswith(".proxy_checker_state.")]
            self.assertEqual(leftovers, [])
        finally:
            if os.path.exists(path):
                os.unlink(path)

    def test_merge_state_updates_and_prunes(self):
        now = 1000.0
        existing = {"old": {"proxy": "old", "ok": True, "last_seen": now - 10 * 86400}}
        results = [{"node_key": "new", "proxy": "new", "port": 18001, "ok": True, "latency_ms": 10, "country": "DE"}]
        merged = proxy_checker.merge_state(existing, results, now=now, stale_after=1000)
        self.assertIn("new", merged)
        self.assertNotIn("old", merged)
        self.assertTrue(merged["new"]["ok"])
        self.assertEqual(merged["new"]["last_seen"], now)

    def test_merge_state_keeps_failed_seen_node(self):
        now = 1000.0
        results = [{"node_key": "n0", "proxy": "n0", "port": 18000, "ok": False, "latency_ms": 10, "country": "", "reason": "google-api-status-403"}]
        merged = proxy_checker.merge_state({}, results, now=now, stale_after=1000)
        self.assertIn("n0", merged)
        self.assertFalse(merged["n0"]["ok"])
        self.assertEqual(merged["n0"]["reason"], "google-api-status-403")

    def test_select_best_with_state_fallback(self):
        candidates = [{"node_key": "n0", "proxy": "n0", "port": 18000, "ok": False, "latency_ms": 10}]
        state = {"n0": {"proxy": "n0", "last_pass": 1000.0, "latency_ms": 10}}
        best = proxy_checker.select_best_with_state(candidates, state, now=1001.0, max_age=100)
        self.assertEqual(best["proxy"], "n0")

    def test_select_best_with_state_rejects_stale_entry(self):
        candidates = [{"node_key": "n0", "proxy": "n0", "port": 18000, "ok": False, "latency_ms": 10}]
        state = {"n0": {"proxy": "n0", "last_pass": 1.0, "latency_ms": 10}}
        self.assertIsNone(proxy_checker.select_best_with_state(candidates, state, now=1000.0, max_age=10))

    def test_select_best_with_state_rejects_unknown_key(self):
        candidates = [{"node_key": "n0", "proxy": "n0", "port": 18000, "ok": False, "latency_ms": 10}]
        state = {"other": {"proxy": "other", "last_pass": 1000.0, "latency_ms": 10}}
        self.assertIsNone(proxy_checker.select_best_with_state(candidates, state, now=1001.0, max_age=100))

    def test_node_key_for_listener_uses_proxy_identity(self):
        proxies = {"n0": {"name": "n0", "type": "vless", "server": "Example.com."}}
        key = proxy_checker.node_key_for_listener({"proxy": "n0", "port": 18000}, proxies)
        self.assertEqual(key, "vless|example.com|18000")


if __name__ == "__main__":
    unittest.main()

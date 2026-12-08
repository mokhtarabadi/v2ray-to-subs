#!/usr/bin/env python3
"""Credential-free proxy exit checker for mihomo.

Scores every proxy exit through its own mixed listener, then selects a passing
node in the mihomo PROXY group through the local REST API. No Google account,
cookie, session, or API key is read or transmitted. Only the local mihomo controller secret from the generated config is sent to localhost.

Signals are deliberately credential-free:

* ``generativelanguage.googleapis.com/v1beta/models?pageSize=1&key=x`` answers
  400 ("API key not valid") on an accepted exit and 403 on an exit Google
  refuses outright. The literal ``x`` is a dummy value, not a credential.
* Cloudflare trace supplies the exit country for a conservative country gate.
* ip-api.com reports hosting/proxy/mobile flags to reject datacenter exits.
* Repeated probes reject flaky exits and pick the lowest-latency survivor.

These signals filter bad exits; they cannot prove that a signed-in AI Studio
prompt will succeed. That verdict requires a Google session and is out of scope.

Sibling docs: README.md | Decisions: systemd/DECISIONS.md
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import tempfile
import time
import urllib.request
from urllib.error import HTTPError
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Callable, Dict, List, Optional

import yaml

from proxy_converter import normalize_host, run as convert_run

logger = logging.getLogger(__name__)

# Dummy-key probe. 400 means the route reaches Google and the key is invalid;
# 403 means Google refused the exit IP before evaluating the key.
GOOGLE_API_PROBE_URL = (
    "https://generativelanguage.googleapis.com/v1beta/models?pageSize=1&key=x"
)
CLOUDFLARE_TRACE_URL = "https://www.cloudflare.com/cdn-cgi/trace"
IP_API_URL = (
    "http://ip-api.com/json/"
    "?fields=status,countryCode,isp,org,as,hosting,proxy,mobile,query"
)

# Exits in these countries were absent from the published AI Studio
# available-regions list at research time. This is a conservative soft gate;
# operators can override it with --blocked-countries.
DEFAULT_BLOCKED_COUNTRIES = {"IR", "RU", "BY", "KP", "SY", "CU"}

DEFAULT_CONFIG = os.path.expanduser("~/.config/mihomo/clash_config.yaml")
DEFAULT_STATE_FILE = os.path.expanduser("~/.config/mihomo/proxy_checker_state.json")
STALE_STATE_SECONDS = 7 * 24 * 60 * 60
STATE_FALLBACK_SECONDS = 24 * 60 * 60

# Credential-free strict checks. Only the Google AI Studio / Gemini pages
# distinguished a good exit from a datacenter exit in live A/B testing; the
# Docker and GitHub checks catch broken routes but add no region signal.
STRICT_ENDPOINTS = [
    {"name": "aistudio-welcome", "url": "https://aistudio.google.com/welcome", "expect": 200, "forbidden": []},
    {"name": "aistudio-regions", "url": "https://aistudio.google.com/docs/available-regions", "expect": 200, "forbidden": []},
    {"name": "gemini-app", "url": "https://gemini.google.com/app", "expect": [200, 302], "forbidden": ["currently supported in your country"]},
    {"name": "docker-token", "url": "https://auth.docker.io/token?service=registry.docker.io&scope=repository:library/alpine:pull", "expect": 200, "forbidden": []},
    {"name": "github-api", "url": "https://api.github.com/", "expect": 200, "forbidden": []},
]


def google_api_ok(status: int) -> bool:
    """Return True only for the 400 answer that proves a usable route."""
    return status == 400


def trace_country(body: str) -> Optional[str]:
    """Extract the two-letter ``loc`` value from a Cloudflare trace body."""
    for line in (body or "").splitlines():
        if line.startswith("loc="):
            code = line.split("=", 1)[1].strip().upper()
            return code or None
    return None


def is_blocked_country(
    code: str, blocked: Optional[set] = None
) -> bool:
    """Return True when an exit country is in the blocked set."""
    if not code:
        return False
    rules = DEFAULT_BLOCKED_COUNTRIES if blocked is None else blocked
    return str(code).strip().upper() in rules


def ip_flags_ok(data: Dict[str, Any], allow_mobile: bool = False) -> tuple:
    """Return (ok, reason) for ip-api ownership flags.

    A clean exit is not marked as hosting, proxy, or (by default) mobile, and
    the lookup itself must have succeeded.
    """
    if str(data.get("status") or "") != "success":
        return False, "status"
    if data.get("hosting"):
        return False, "hosting"
    if data.get("proxy"):
        return False, "proxy"
    if data.get("mobile") and not allow_mobile:
        return False, "mobile"
    return True, ""


def select_best(candidates: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Return the healthy candidate with the lowest recorded latency."""
    healthy = [c for c in candidates if c.get("ok")]
    if not healthy:
        return None
    def safe_latency(candidate):
        try:
            return float(candidate.get("latency_ms", 1 << 30))
        except (ValueError, TypeError):
            return float(1 << 30)

    return min(healthy, key=safe_latency)


def load_state(path: str = DEFAULT_STATE_FILE) -> Dict[str, Any]:
    """Load the persisted checker snapshot, returning an empty mapping on error."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError, TypeError):
        return {}
    nodes = data.get("nodes") if isinstance(data, dict) else None
    return nodes if isinstance(nodes, dict) else {}


def save_state(path: str, nodes: Dict[str, Any]) -> None:
    """Atomically write the checker snapshot so a partial file cannot be read."""
    directory = os.path.dirname(os.path.expanduser(path)) or "."
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".proxy_checker_state.", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump({"nodes": nodes}, handle, sort_keys=True, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, os.path.expanduser(path))
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def merge_state(existing, results, now=None, stale_after=STALE_STATE_SECONDS):
    """Merge new results into the snapshot and prune stale entries."""
    merged = dict(existing or {})
    now = time.time() if now is None else float(now)
    seen = set()
    for result in results or []:
        key = result.get("node_key")
        if not key:
            continue
        seen.add(key)
        entry = dict(merged.get(key, {}))
        entry["proxy"] = result.get("proxy")
        entry["port"] = result.get("port")
        entry["country"] = result.get("country")
        entry["latency_ms"] = result.get("latency_ms")
        entry["ok"] = bool(result.get("ok"))
        entry["reason"] = result.get("reason", "")
        entry["strict"] = result.get("strict", {})
        entry["last_seen"] = now
        if result.get("ok"):
            entry["last_pass"] = now
        merged[key] = entry
    for key in list(merged):
        if key in seen:
            continue
        last_seen = float((merged[key] or {}).get("last_seen", 0) or 0)
        if now - last_seen > stale_after:
            del merged[key]
    return merged


def select_best_with_state(candidates, state, now=None, max_age=STATE_FALLBACK_SECONDS):
    """Fall back to a recently passing node still present in the new config."""
    best = select_best(candidates)
    if best is not None:
        return best
    now = time.time() if now is None else float(now)
    keys = {c.get("node_key") for c in candidates if c.get("node_key")}
    fresh = [
        (key, entry)
        for key, entry in (state or {}).items()
        if key in keys
        and entry.get("last_pass")
        and now - float(entry.get("last_pass", 0) or 0) <= max_age
    ]
    if not fresh:
        return None
    fresh.sort(key=lambda item: (-float(item[1].get("last_pass", 0) or 0), float(item[1].get("latency_ms", 1 << 30) or (1 << 30))))
    key = fresh[0][0]
    return next((c for c in candidates if c.get("node_key") == key), None)


def _usable_port(value: Any) -> Optional[int]:
    """Return a valid TCP port or None for malformed config values."""
    try:
        port = int(value)
    except (TypeError, ValueError):
        return None
    return port if 0 < port < 65536 else None


def load_listeners(path: str) -> List[Dict[str, Any]]:
    """Read the generated config and return its usable mixed listeners."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            config = yaml.safe_load(handle) or {}
    except (OSError, yaml.YAMLError) as exc:
        logger.error("Cannot read config %s: %s", path, exc)
        return []
    listeners = config.get("listeners") or []
    return [
        item
        for item in listeners
        if isinstance(item, dict)
        and item.get("proxy")
        and _usable_port(item.get("port")) is not None
    ]


def load_proxy_map(path: str) -> Dict[str, Any]:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            config = yaml.safe_load(handle) or {}
    except (OSError, yaml.YAMLError):
        return {}
    return {
        p.get("name"): p
        for p in (config.get("proxies") or [])
        if isinstance(p, dict) and p.get("name")
    }


def node_key_for_listener(listener, proxies_by_name=None):
    proxies_by_name = proxies_by_name or {}
    name = str(listener.get("proxy") or "")
    port = _usable_port(listener.get("port")) or 0
    proxy = proxies_by_name.get(name, {})
    protocol = str(proxy.get("type") or "unknown").strip().lower()
    host = normalize_host(str(proxy.get("server") or name))
    return "%s|%s|%d" % (protocol, host, port)


def _default_opener(proxies: Dict[str, str]):
    return urllib.request.build_opener(urllib.request.ProxyHandler(proxies))


def probe_url(
    url: str,
    port: int,
    timeout: float = 8.0,
    opener_factory: Optional[Callable] = None,
) -> tuple:
    """Fetch a URL through the mixed listener on ``port``.

    Returns (status, body, latency_ms). Network failures return status 0.
    The optional opener_factory keeps this function testable offline.
    """
    proxy_url = "http://127.0.0.1:%d" % int(port)
    proxies = {"http": proxy_url, "https": proxy_url}
    factory = opener_factory or _default_opener
    req = urllib.request.Request(
        url, headers={"User-Agent": "Mozilla/5.0", "Accept": "*/*"}
    )
    start = time.monotonic()
    try:
        with factory(proxies).open(req, timeout=timeout) as response:
            body = response.read(8192).decode("utf-8", errors="replace")
            status = int(getattr(response, "status", 0) or 0)
    except HTTPError as exc:
        # urllib raises for 400/403; these are verdicts, not transport failures.
        body = exc.read(8192).decode("utf-8", errors="replace")
        status = int(exc.code)
    except Exception as exc:
        logger.debug("Probe failed through port %d: %s", port, exc)
        return 0, "", int((time.monotonic() - start) * 1000)
    return status, body, int((time.monotonic() - start) * 1000)


def strict_check(port, timeout=8.0, opener_factory=None, endpoints=None):
    """Run credential-free strict-service probes through one listener.

    Returns (ok, reason, details). A wrong status or a forbidden body phrase
    rejects the exit. No cookies, sessions, API keys or accounts are used.
    """
    details = {}
    for endpoint in (endpoints if endpoints is not None else STRICT_ENDPOINTS):
        status, body, _ms = probe_url(
            endpoint["url"], port, timeout, opener_factory
        )
        details[endpoint["name"]] = {"status": status}
        expected = endpoint.get("expect", 200)
        accepted = status in expected if isinstance(expected, (list, tuple, set)) else status == expected
        if not accepted:
            return False, "strict-%s-status-%d" % (endpoint["name"], status), details
        lowered = (body or "").lower()
        for phrase in endpoint.get("forbidden", []):
            if phrase.lower() in lowered:
                return False, "strict-%s-body" % endpoint["name"], details
    return True, "", details


def check_node(
    listener: Dict[str, Any],
    timeout: float = 8.0,
    samples: int = 2,
    blocked_countries: Optional[set] = None,
    allow_mobile: bool = False,
    opener_factory: Optional[Callable] = None,
) -> Dict[str, Any]:
    """Run the full credential-free score for one listener."""
    port = _usable_port(listener.get("port")) or 0
    name = str(listener.get("proxy") or "")
    node_key = str(listener.get("node_key") or "")
    latencies: List[int] = []
    country = ""

    for _ in range(max(1, int(samples))):
        status, _body, ms = probe_url(
            GOOGLE_API_PROBE_URL, port, timeout, opener_factory
        )
        if not google_api_ok(status):
            return {
                "proxy": name,
                "port": port,
                "ok": False,
                "latency_ms": ms,
                "country": "",
                "node_key": node_key,
                "reason": "google-api-status-%d" % status,
            }
        latencies.append(ms)

        _status, trace, _ms = probe_url(
            CLOUDFLARE_TRACE_URL, port, timeout, opener_factory
        )
        country = trace_country(trace) or ""
        if is_blocked_country(country, blocked_countries):
            return {
                "proxy": name,
                "port": port,
                "ok": False,
                "latency_ms": max(latencies),
                "country": country,
                "node_key": node_key,
                "reason": "country-blocked",
            }

        status, body, _ms = probe_url(IP_API_URL, port, timeout, opener_factory)
        if status != 200:
            return {
                "proxy": name,
                "port": port,
                "ok": False,
                "latency_ms": max(latencies),
                "country": country,
                "node_key": node_key,
                "reason": "ip-api-status-%d" % status,
            }
        try:
            data = json.loads(body)
        except (ValueError, TypeError):
            return {
                "proxy": name,
                "port": port,
                "ok": False,
                "latency_ms": max(latencies),
                "country": country,
                "node_key": node_key,
                "reason": "ip-api-invalid",
            }
        ok, reason = ip_flags_ok(data, allow_mobile=allow_mobile)
        if not ok:
            return {
                "proxy": name,
                "port": port,
                "ok": False,
                "latency_ms": max(latencies),
                "country": country,
                "node_key": node_key,
                "reason": "ip-%s" % reason,
            }
        ip_country = str(data.get("countryCode") or "").upper()
        if not country and not ip_country:
            return {
                "proxy": name,
                "port": port,
                "ok": False,
                "latency_ms": max(latencies),
                "country": "",
                "node_key": node_key,
                "reason": "country-unknown",
            }
        if is_blocked_country(ip_country, blocked_countries):
            return {
                "proxy": name,
                "port": port,
                "ok": False,
                "latency_ms": max(latencies),
                "country": ip_country or country,
                "node_key": node_key,
                "reason": "country-blocked",
            }

    ok, reason, details = strict_check(port, timeout, opener_factory)
    if not ok:
        return {
            "proxy": name,
            "port": port,
            "ok": False,
            "latency_ms": max(latencies),
            "country": country,
            "node_key": node_key,
            "reason": reason,
            "strict": details,
        }

    return {
        "proxy": name,
        "port": port,
        "ok": True,
        "latency_ms": max(latencies),
        "country": country,
        "node_key": node_key,
        "reason": "",
        "strict": details,
    }


def select_node(
    controller: str,
    secret: str,
    name: str,
    opener_factory: Optional[Callable] = None,
) -> bool:
    """Select ``name`` in the mihomo PROXY group through the REST API."""
    url = controller.rstrip("/") + "/proxies/PROXY"
    headers = {"Content-Type": "application/json"}
    if secret:
        headers["Authorization"] = "Bearer " + secret
    req = urllib.request.Request(
        url,
        data=json.dumps({"name": name}).encode("utf-8"),
        headers=headers,
        method="PUT",
    )
    factory = opener_factory or (lambda: urllib.request.build_opener())
    try:
        with factory().open(req, timeout=5) as response:
            response.read(256)
    except Exception as exc:
        logger.error("Cannot select node %s: %s", name, exc)
        return False
    return True


def load_controller(path: str) -> tuple:
    """Return (external-controller URL, secret) from the generated config."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            config = yaml.safe_load(handle) or {}
    except (OSError, yaml.YAMLError):
        return "http://127.0.0.1:9090", ""
    controller = str(config.get("external-controller") or "127.0.0.1:9090")
    if not controller.startswith("http"):
        controller = "http://" + controller
    return controller, str(config.get("secret") or "")


def generate_config(urls: List[str], out: str) -> int:
    """Regenerate a TUN-off, per-proxy-listener config from public pools."""
    return convert_run(
        urls=urls,
        clash_out=out,
        tun_enabled=False,
        unique_host=True,
        per_proxy_ports=True,
    )


def main(argv: Optional[List[str]] = None) -> int:
    """Run the two-stage score and select the best passing node."""
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--config", default=DEFAULT_CONFIG)
    ap.add_argument("--controller", default="")
    ap.add_argument("--urls", nargs="*", default=None)
    ap.add_argument("--clash-out", default=None)
    ap.add_argument("--timeout", type=float, default=8.0)
    ap.add_argument("--samples", type=int, default=2)
    ap.add_argument("--workers", type=int, default=20)
    ap.add_argument("--blocked-countries", default="")
    ap.add_argument("--state-file", default=DEFAULT_STATE_FILE)
    ap.add_argument("--allow-mobile", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args(argv)
    workers = max(1, int(args.workers))
    timeout = max(1.0, float(args.timeout))
    samples = max(1, int(args.samples))

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s - %(levelname)s - %(message)s",
    )

    out = args.clash_out or args.config
    if args.urls:
        rc = generate_config(args.urls, out)
        if rc != 0:
            logger.error("Config generation failed")
            return 1

    listeners = load_listeners(out)
    if not listeners:
        logger.error("No per-proxy listeners found in %s", out)
        return 1
    proxy_map = load_proxy_map(out)
    for item in listeners:
        if "node_key" not in item:
            item["node_key"] = node_key_for_listener(item, proxy_map)
    state = load_state(args.state_file)

    blocked = (
        {c.strip().upper() for c in args.blocked_countries.split(",") if c.strip()}
        if args.blocked_countries
        else DEFAULT_BLOCKED_COUNTRIES
    )

    # Stage 1: one cheap Google API probe per listener drops dead or refused exits.
    survivors: List[Dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {
            pool.submit(
                probe_url, GOOGLE_API_PROBE_URL, int(item["port"]), timeout
            ): item
            for item in listeners
        }
        for future in as_completed(futures):
            item = futures[future]
            try:
                status, _body, _ms = future.result()
            except Exception as exc:
                logger.debug("Probe task failed: %s", exc)
                status = 0
            if google_api_ok(status):
                survivors.append(item)
    logger.info("Google API pass: %d/%d listeners", len(survivors), len(listeners))

    # Stage 2: country, ownership and stability checks on the survivors.
    results: List[Dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {
            pool.submit(
                check_node,
                item,
                timeout,
                samples,
                blocked,
                args.allow_mobile,
            ): item
            for item in survivors
        }
        for future in as_completed(futures):
            try:
                results.append(future.result())
            except Exception as exc:
                logger.debug("Score task failed: %s", exc)

    state = merge_state(state, results)
    try:
        save_state(args.state_file, state)
    except Exception as exc:
        logger.warning("Could not save checker state %s: %s", args.state_file, exc)

    best = select_best(results)
    if not best:
        best = select_best_with_state(results, state)
    if not best:
        logger.warning("No passing exit found; current mihomo selection unchanged")
        return 1
    logger.info(
        "Selected %s on port %d (%d ms, country %s)",
        best["proxy"], best["port"], best["latency_ms"], best["country"] or "unknown",
    )
    if args.dry_run:
        return 0

    controller, secret = load_controller(out)
    if args.controller:
        controller = args.controller
    if not select_node(controller, secret, best["proxy"]):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

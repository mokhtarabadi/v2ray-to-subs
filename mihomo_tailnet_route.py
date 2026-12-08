#!/usr/bin/env python3
"""Steer Tailnet exit-node traffic into the mihomo TUN device.

Peer packets arriving on tailscale0 are marked by nftables (public
destinations only), then an ip rule at priority 5100 routes marked packets
into a dedicated table whose default route is the mihomo TUN device.
Host-originated traffic is never marked and keeps the main routing table,
so the host default route and the checker are untouched.

Mihomo must run with tun.enable=true, auto-route=false and
auto-redirect=false (interface-only mode). This script only installs the
steering; it never touches mihomo state.

Sibling Docs: systemd/README.md | Decisions: systemd/DECISIONS.md
"""

from __future__ import annotations

import argparse
import logging
import signal
import subprocess
import sys
import time
from typing import Callable, List, Optional, Tuple

logger = logging.getLogger(__name__)

TUN_DEVICE = "mihomo"
TAILNET_IFACE = "tailscale0"
TABLE_ID = 2022
RULE_PRIO = 5100
MARK = "0x10000"
NFT_TABLE = "mihomo_tailnet"

TAILNET_V4 = "100.64.0.0/10"
TAILNET_V6 = "fd7a:115c:a1e0::/48"

PRIVATE_V4 = [
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "198.18.0.0/15",
    "169.254.0.0/16",
    "224.0.0.0/4",
    "240.0.0.0/4",
]
PRIVATE_V6 = [
    "::1/128",
    "fc00::/7",
    "fe80::/10",
    "2001:db8::/32",
]

Runner = Callable[..., Tuple[int, str, str]]


def real_runner(argv: List[str], input_text: Optional[str] = None) -> Tuple[int, str, str]:
    proc = subprocess.run(
        argv,
        input=input_text,
        text=True,
        capture_output=True,
        check=False,
    )
    return proc.returncode, proc.stdout, proc.stderr


def nft_script(family: str) -> str:
    """Return the nftables program for one address family (ip or ip6)."""
    if family == "ip":
        addr = "ip"
        src = TAILNET_V4
        private = PRIVATE_V4
    elif family == "ip6":
        addr = "ip6"
        src = TAILNET_V6
        private = PRIVATE_V6
    else:
        raise ValueError("family must be ip or ip6: %r" % family)
    dests = ", ".join(private)
    return (
        "add table %s %s\n"
        "add chain %s %s prerouting {\n"
        " type filter hook prerouting priority mangle; policy accept;\n"
        "}\n"
        'add rule %s %s prerouting iifname "%s" %s saddr %s %s daddr { %s } counter return\n'
        'add rule %s %s prerouting iifname "%s" %s saddr %s counter mark set %s\n'
        % (
            family,
            NFT_TABLE,
            family,
            NFT_TABLE,
            family,
            NFT_TABLE,
            TAILNET_IFACE,
            addr,
            src,
            addr,
            dests,
            family,
            NFT_TABLE,
            TAILNET_IFACE,
            addr,
            src,
            MARK,
        )
    )


def _ensure_nft(runner: Runner, family: str, changes: List[str]) -> None:
    rc, _out, _err = runner(["nft", "list", "table", family, NFT_TABLE])
    if rc == 0:
        return
    runner(["nft", "delete", "table", family, NFT_TABLE])
    rc, _out, err = runner(["nft", "-f", "-"], input_text=nft_script(family))
    if rc == 0:
        changes.append("nft-%s" % family)
    else:
        logger.warning("nft apply failed for %s: %s", family, err.strip())


def _rule_present(out: str) -> bool:
    for line in out.splitlines():
        if "%d:" % RULE_PRIO in line and "fwmark %s" % MARK in line:
            return ("lookup %d" % TABLE_ID) in line
    return False


def _ensure_rule(runner: Runner, family_args: List[str], label: str, changes: List[str]) -> None:
    rc, out, _err = runner(["ip"] + family_args + ["rule", "show"])
    if rc == 0 and _rule_present(out):
        return
    rc, _out, err = runner(
        ["ip"] + family_args + ["rule", "add", "prio", str(RULE_PRIO), "fwmark", MARK, "lookup", str(TABLE_ID)]
    )
    if rc == 0:
        changes.append("rule-%s" % label)
    else:
        logger.warning("ip rule add failed for %s: %s", label, err.strip())


def apply(runner: Optional[Runner] = None) -> Tuple[bool, List[str]]:
    """Install steering if the TUN device exists. Return (applied, changes)."""
    runner = runner or real_runner
    rc, _out, _err = runner(["ip", "link", "show", "dev", TUN_DEVICE])
    if rc != 0:
        return False, ["device-missing"]

    changes: List[str] = []
    _ensure_nft(runner, "ip", changes)
    _ensure_nft(runner, "ip6", changes)

    rc, _out, err = runner(
        ["ip", "route", "replace", "default", "dev", TUN_DEVICE, "table", str(TABLE_ID)]
    )
    if rc == 0:
        changes.append("route-v4")
    else:
        logger.warning("route replace v4 failed: %s", err.strip())
    rc, _out, err = runner(
        ["ip", "-6", "route", "replace", "default", "dev", TUN_DEVICE, "table", str(TABLE_ID)]
    )
    if rc == 0:
        changes.append("route-v6")
    else:
        logger.warning("route replace v6 failed: %s", err.strip())

    _ensure_rule(runner, [], "v4", changes)
    _ensure_rule(runner, ["-6"], "v6", changes)
    return True, changes


def remove(runner: Optional[Runner] = None) -> List[str]:
    """Delete steering rules, routes and nftables tables."""
    runner = runner or real_runner
    changes: List[str] = []
    for family_args, label in (([], "v4"), (["-6"], "v6")):
        rc, _out, _err = runner(
            ["ip"] + family_args + ["rule", "del", "prio", str(RULE_PRIO)]
        )
        if rc == 0:
            changes.append("rule-del-%s" % label)
        rc, _out, _err = runner(
            ["ip"] + family_args + ["route", "flush", "table", str(TABLE_ID)]
        )
        if rc == 0:
            changes.append("route-flush-%s" % label)
    for family in ("ip", "ip6"):
        rc, _out, _err = runner(["nft", "delete", "table", family, NFT_TABLE])
        if rc == 0:
            changes.append("nft-del-%s" % family)
    return changes


def watch(runner: Optional[Runner] = None, interval: float = 3.0) -> int:
    """Re-apply steering forever so TUN recreation cannot drop the routes."""
    runner = runner or real_runner

    def _stop(_signum, _frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    logger.info("watching TUN device %s every %.0fs", TUN_DEVICE, interval)
    try:
        while True:
            applied, changes = apply(runner)
            if changes and changes != ["device-missing"]:
                logger.info("steering applied: %s", ",".join(changes))
            elif not applied:
                logger.debug("TUN device missing, retrying")
            time.sleep(interval)
    except KeyboardInterrupt:
        logger.info("removing steering on shutdown")
        remove(runner)
        return 0


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="command", required=True)
    sub.add_parser("apply", help="Install steering once (device must exist)")
    sub.add_parser("remove", help="Delete steering rules, routes and tables")
    watch_parser = sub.add_parser("watch", help="Re-apply steering forever")
    watch_parser.add_argument("--interval", type=float, default=3.0)
    args = ap.parse_args(argv)

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s - %(levelname)s - %(message)s",
    )
    if args.command == "apply":
        applied, changes = apply()
        print(",".join(changes) if changes else "no-change")
        return 0 if applied else 1
    if args.command == "remove":
        print(",".join(remove()))
        return 0
    return watch(interval=max(0.5, float(args.interval)))


if __name__ == "__main__":
    raise SystemExit(main())

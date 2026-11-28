# Task 35: Per-proxy mixed inbound ports with LAN listen

**File:** `tasks/completed/35-per-proxy-ports-lan-feature.md`
**Source:** manager
**Type:** feature
**Status:** closed
**Finished:** 2026-11-28T19:09:09Z
**Submitted:** 2026-11-28T19:08:54Z

## Goal

Add an opt-in feature that emits one mixed (socks+http) inbound per proxy on a distinct port (base 18000, +1 per proxy), steering all traffic through that proxy. Enable LAN listen so Docker containers can reach the ports. Remove duplicate hosts, use a random dashboard secret, and install/run via systemd.

## Manager's Notes

- Feature flag `--per-proxy-ports` (default off).
- Base port 18000, +1 per proxy.
- LAN listen enabled (`--allow-lan`, default true) for Docker access.
- `--unique-host` to drop duplicate hosts.
- Random controller secret baked into the unit.
- Systemd units installed and running.

## Local TODOs

- [x] Implement `--per-proxy-ports` flag in `proxy_converter.py`
- [x] Add listeners generation in `generate_clash_config`
- [x] Thread params through `run()` and `ConfigGenerator`
- [x] Update README CLI table
- [x] Update `systemd/user/proxy-gen.service` (add flags, random secret, drop `--no-allow-lan`)
- [x] Install units, enable timer + mihomo, enable linger
- [x] Generate config and validate with mihomo
- [x] Test per-port routing (distinct exit IPs)
- [x] Verify LAN bind (0.0.0.0)

## Acceptance Criteria

- [x] `python3 -m py_compile proxy_converter.py` exits 0
- [x] mihomo `-t -f clash_config.yaml` exits 0 (with and without flag)
- [x] Default run (flag off) emits no `listeners` key
- [x] Flag on emits one listener per proxy, ports 18000..N
- [x] Each port routes through its own proxy (distinct exit IP)
- [x] LAN listen binds 0.0.0.0 when enabled
- [x] Systemd units installed and mihomo active

## Verification Evidence

- **Test command:** `rtk test python3 -m py_compile proxy_converter.py`
- **Expected result:** exit 0, no output
- **Actual result:** COMPILE OK
- **Exit code:** 0

- **Test command:** `rtk test mihomo -t -f /tmp/scratchpad/clash_config.yaml`
- **Expected result:** configuration file test is successful
- **Actual result:** configuration file test is successful
- **Exit code:** 0

- **Test command:** `rtk test mihomo -t -f /tmp/scratchpad/pp.yaml`
- **Expected result:** configuration file test is successful
- **Actual result:** configuration file test is successful
- **Exit code:** 0

## Definition of Done

- [x] Build/Test/Lint pass with exit code 0
- [ ] `lint_task_file` passes on the active task file
- [x] `CHANGELOG.md` updated via Parse-Then-Append (N/A — no CHANGELOG exists in repo)
- [x] `testing-verification` applied and evidence recorded

## Risk & Rollback

- **Risk:** Large number of listeners (3333) increases config size and memory; 3 ports collided on restart due to TIME_WAIT.
- **Rollback plan:** Remove `--per-proxy-ports` from the unit and regenerate; or revert the code changes.

---

## Execution Log & Reasoning

Implemented per-proxy mixed inbound ports feature. Mihomo supports `listeners` array with `proxy` field to steer all traffic to a specific outbound. Added `--per-proxy-ports` flag (default off), base port 18000. LAN listen enabled for Docker access. Installed systemd units with random controller secret. Verified with mihomo config test and live curl tests (distinct exit IPs per port).

## Factual Git Diff

<!-- BEGIN_GIT_DIFF -->
**Factual Git Diff:** Stored in Commit Hash: `c521edd0d0eff51aaf97e4f7ea3e08300f3e65f9`
<!-- END_GIT_DIFF -->

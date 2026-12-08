# Task 43: Stability hardening and controller secret externalization

**File:** `tasks/completed/43-stability-hardening-and-secret-externalization.md`
**Source:** manager
**Type:** feature
**Status:** closed
**Finished:** 2026-12-08T05:36:48Z
**Submitted:** 2026-12-07T20:24:17Z
**Started:** 2026-12-07T19:01:10Z

## Source Context

### Variant C: Manager (manager)

## Goal

Harden the installed proxy service so scheduled generation, mihomo reload, and checker runs do not deadlock; give the checker a persistent snapshot keyed by stable node identity; externalize the controller secret from the tracked unit; and document the limits. Keep TUN off and proxy-only behavior.

## Manager's Notes

- Target host is this machine. Per-user systemd units only.
- Fix the `proxy-gen` / `mihomo` reload ordering cycle.
- Make the checker interval longer than its observed runtime.
- Persist checker verdicts by IP/address plus port so a refresh cannot lose all node history.
- Externalize the 32-character controller secret without printing its value.
- Use only Python standard library plus PyYAML. No new dependencies.
- No Google credentials, sessions, or prompt verification.

<!-- These sections are unconditional per lint contract — DO NOT move back inside variants -->

## Local TODOs

- [x] Re-read AGENTS.md, docs/conventions.md, systemd/README.md and systemd/DECISIONS.md
- [x] Fix systemd reload ordering and checker interval
- [x] Add checker snapshot state keyed by stable node identity
- [x] Externalize the controller secret into a protected file
- [x] Update README, systemd README, DECISIONS and docs/systemd-setup
- [x] Add unit tests for state load, merge, prune and selection
- [x] Verify with py_compile, unittest, mihomo -t, systemd-analyze verify and a dry-run checker run
- [x] Record evidence and complete the QA transition

## Acceptance Criteria

- [x] `proxy-gen.service` completes its `ExecStartPost` without waiting on a mihomo reload job
- [x] `mihomo.service` can reload without waiting for `proxy-gen.service`
- [x] Checker interval is at least twice the observed run time
- [x] Checker writes a JSON snapshot keyed by protocol + normalized host + port
- [x] Snapshot prunes stale entries and survives a refresh
- [x] No-pass selection can fall back to a passing node still listed in the new config
- [x] Controller secret is loaded from a protected `EnvironmentFile`, not from command-line or tracked unit
- [x] Checker adds credential-free strict-service checks that distinguish good exits from datacenter exits
- [x] `proxy_checker.py` uses only stdlib + PyYAML
- [x] `python3 -m py_compile proxy_checker.py proxy_converter.py` exits 0
- [x] `python3 -m unittest discover -s tests -v` exits 0
- [x] Generated config passes `mihomo -t -f`
- [x] New and changed units pass `systemd-analyze verify`

## Verification Evidence

- **Test command:** rtk test python3 -m unittest discover -s tests -v
- **Expected result:** all checker and converter tests pass with exit 0
- **Actual result:** `Ran 46 tests in 0.010s / OK` — 32 checker tests plus state, VLESS and converter tests.
- **Exit code:** 0

> Verification runner rule: `[exact command]` is the complete underlying test command. The first verification run MUST use the `rtk test` prefix; record the exact prefixed command above. A raw rerun is allowed only after a failed RTK run for detailed diagnostics.

Additional verification on this machine (2026-12-07):

| # | Command | Expected | Actual | Exit code |
| --- | --- | --- | --- | --- |
| 1 | `python3 -m py_compile proxy_checker.py proxy_converter.py` | no output | no output | 0 |
| 2 | `mihomo -t -f ~/.config/mihomo/clash_config.yaml` | config test successful | `configuration file ... test is successful` (3347 proxies) | 0 |
| 3 | `systemd-analyze verify` on all five user units | no unit errors | only unrelated host `CPUAccounting` warnings | 0 |
| 4 | `systemctl --user start proxy-gen.service` (kill-based post) | completes, Result=success | `ActiveState=inactive, Result=success, ExecMainStatus=0` | 0 |
| 5 | `systemctl --user start proxy-gen.service` (API `PUT /configs` post) | completes, mihomo reloads in place | `Result=success`; loaded proxies 3347/3347, missing 0 | 0 |
| 6 | `systemctl --user start proxy-check.service` | selects a passing node | `vless-3b1cdc6e657a` port 19353, 419 ms, NL; wall ~4 min, mem 1.5G | 0 |
| 7 | live exit via `http://127.0.0.1:8118` | Cloudflare trace + Google 400 | `ip=2a12:3200:0:2::28 loc=NL`, `google_api=400` | 0 |
| 8 | `grep` baked secret in tracked unit | no literal secret | no match | 0 |
| 9 | state file `~/.config/mihomo/proxy_checker_state.json` | mode 600, nodes persisted | mode 600, 396 nodes | 0 |
| 10 | `strict_check` through selected node 19353 | all strict endpoints pass | 200/200/302/200/200 | 0 |
| 11 | full checker run with strict checks | selects passing node with strict state | `vless-5634fff48013` port 19589, US, 505 ms; strict statuses all pass | 0 |
| 12 | live exit via mixed 8118 | Cloudflare trace + Google 400 | `ip=38.125.120.177 loc=US`, `google_api=400` | 0 |
| 13 | full checker run with TUN active | selects node, no interference from TUN | `vless-e191460ccc14` port 20872, SE, 381 ms; wall ~4.4 min | 0 |
| 14 | `mihomo` TUN device with caps | device up with v4 + v6 as user service | `mihomo` UP, `198.18.0.1/30`, `fdfe:dcba:9876::1/126` | 0 |
| 15 | steering plane | ip rule 5100 v4+v6, table 2022 via TUN | both present; Tailscale 5210–5270 untouched | 0 |
| 16 | host isolation | main default route unchanged | `default via 194.76.154.1 dev ens3` | 0 |
| 17 | exit-node advertisement | Tailscale offers exit node | `tailscale status` shows `offers exit node` | 0 |

Strict Tooling Gate: repo root `/home/mohammad/v2ray-to-subs`; marker scan list `requirements.txt`, `pyproject.toml`, `package.json`, `build.gradle.kts`; matched skills list empty; reason phrase: plain single-file Python converter plus checker, no framework marker, so the base `rtk test` suite plus `lint_task_file` is the gate.

## Definition of Done

The task is NOT done unless ALL of the following are true (unconditional, applies to every source type):

- [x] Build/Test/Lint pass with exit code 0
- [x] `lint_task_file` passes on the active task file
- [ ] `CHANGELOG.md` updated via Parse-Then-Append (N/A — file absent under the approved converter-only scope; recorded skip)
- [x] `testing-verification` applied and evidence recorded

> **Box-checking mandate:** During the implementation `<summary_phase>`, the Hands MUST check every `## Acceptance Criteria` and `## Definition of Done` box that is genuinely satisfied by the recorded `## Verification Evidence` — do NOT defer box-checking to a closure task. See `<hands_protocols>` for the authoritative instruction.

## Risk & Rollback

- **Risk:** Ordering changes can make mihomo start before config exists on first boot; reload behavior can change under heavy config sizes.
- **Rollback plan:** Revert unit changes and restore the previous `ExecStartPost` reload line; remove snapshot and secret-file handling from the checker.

---

## Execution Log & Reasoning

### Scope change (Manager instruction, same task, no new task file)

- The original goal kept TUN off. The Manager then instructed: enable TUN so Tailnet peers using this host as exit node egress through the checker-selected proxy, with host traffic untouched and rules off (interface-only TUN).
- Implemented as: `--tun --ipv6` in the generator unit, interface-only TUN block (`auto-route: false`, `auto-redirect: false`), `mihomo_tailnet_route.py` plus root system unit marking only `tailscale0`-ingress peer traffic, binary file caps, and exit-node advertisement. This supersedes the "TUN stays off" line for this host; the proxy-only routing shape (private/LAN DIRECT, MATCH,PROXY) is unchanged.

### Implementation (2026-12-07, no Brain turns per Manager instruction)

- F1: `proxy-gen.service` `ExecStartPost` first moved from `systemctl reload` to `systemctl kill --signal=HUP`, then — after reading the official mihomo API docs (`POST /restart`, `PUT /configs`) — to `curl -X PUT http://127.0.0.1:9090/configs` with the secret from `EnvironmentFile`. Verified: generation completes with `Result=success` and all 3347 generated proxies are loaded (missing 0).
- F2: `proxy-check.timer` 10min → 30min; checker flags `--timeout 5 --workers 60`. Observed run dropped from ~11.5 min wall / 2.8G peak to ~4 min wall / 1.5G peak.
- F4: JSON snapshot at `~/.config/mihomo/proxy_checker_state.json` (mode 600, atomic write), keyed by protocol + normalized host + port; `merge_state` prunes entries unseen for 7 days; `select_best_with_state` falls back to a recently passing node still present (24h window). Nine new unit tests cover load, save, merge, prune and fallback.
- F5: secret moved to `~/.config/mihomo/controller-secret` (mode 600, 32 hex chars, generated via `openssl rand -hex 16`); tracked unit carries only `${MIHOMO_CONTROLLER_SECRET}` via `EnvironmentFile`. Install docs updated with the creation step.
- Fixed `save_state` literal-newline bug found by the new round-trip test.
- Also verified during install: strict VLESS encryption validator (uncommitted follow-up from the earlier session) plus 5 regression tests; `mihomo -t` passes on the regenerated config.
- Install state: all five units installed and enabled, in sync with the repo; generator timer fires at 00/06/12/18; mihomo active; checker selected `vless-3b1cdc6e657a` (NL); live exit `2a12:3200:0:2::28` with Google probe 400.
- TUN/tailnet (same task, Manager instruction): caps proven by unprivileged TUN spike; live config regenerated with `--tun --ipv6`; `PUT /configs` post reloaded all 3347 proxies; device `mihomo` up after restart; steering rules and table 2022 verified live; host default route unchanged; checker re-ran cleanly with TUN active.
- No commit, push, add, checkout, or Brain turn was executed.

### AI Studio strict-check research (no credentials)

- Reproduced the failure: via the selected NL node, anonymous AI Studio goes to `/welcome` then `accounts.google.com` sign-in; Firefox with a signed-in account redirected to `/docs/available-regions`.
- Read the official `available-regions` and `troubleshoot-ai-studio` pages through the working proxy. Google lists unsupported region, VPN/proxy routing, Terms of Service, multiple signed-in accounts, age 18+, account verification and Workspace admin as separate gates.
- Reviewed Gemini Config Checker (`region.go`: signed-in browser, AI Studio blocked = redirect to `available-regions`) and the independent LxBox issue #5, which concluded no session-free API can reliably predict the signed-in region wall.
- Live A/B tested 15 endpoints through the good NL exit and the bad datacenter host. Only `aistudio.google.com/welcome`, `aistudio.google.com/docs/available-regions`, `gemini.google.com/app` (200 vs 403) and the existing dummy-key Gemini API probe (400 vs 403) discriminated. Spotify, Apple, YouTube Music and Docker Hub returned identical statuses on both exits, so they add no region signal.
- Implemented five credential-free strict checks in `proxy_checker.py`: the three discriminating Google pages plus Docker Hub token and GitHub API as broad route checks. A forbidden Gemini country phrase rejects a node; anonymous 302 to sign-in is accepted. Three unit tests cover status and body rejection.
- Final live checker selected a US node whose state records all five strict checks passing; live exit `38.125.120.177`, Google API 400. This raises confidence but cannot prove AI Studio will open or that a prompt succeeds.

### Closure acceptance 2026-12-08

- Manager accept quote: `approved for closure our working tree changes`.
- Final gate before closure: `rtk test python3 -m unittest discover -s tests` → `Ran 59 tests / OK`, exit 0; `py_compile` on all three Python files exit 0; `lint_task_file` passed.
- Runtime teardown (per Manager instruction, same task): all mihomo user units disabled and removed, system steering unit/script removed, steering rules flushed, binary caps dropped, Tailscale logged out with exit node unadvertised, apt packages purged plus autoremove/clean, runtime artifacts deleted. Tailscale binary gone; host has no proxy services left running.

## Factual Git Diff

<!-- BEGIN_GIT_DIFF -->
**Factual Git Diff:** Stored in Commit Hash: `395b9ffca08b7a043c935f7c3772fc41d1091a41`
<!-- END_GIT_DIFF -->

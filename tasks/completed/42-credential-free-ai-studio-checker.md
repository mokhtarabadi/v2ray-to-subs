# Task 42: Credential-free AI Studio clean-exit checker

**File:** `tasks/qa/42-credential-free-ai-studio-checker.md`
**Source:** manager
**Type:** feature
**Status:** in-progress
**Submitted:** 2026-12-07T16:24:34Z
**Started:** 2026-12-07T16:08:58Z

## Source Context

### Variant C: Manager (manager)

## Goal

Set up the project on this machine so it always uses a proxy exit that is likely to work with Google AI Studio, without any Google account, cookie, API key, or other credential. Generate the mihomo config every 6 hours from one or more public subscription pools with TUN disabled and proxy-only routing, then run a second periodic service that scores every proxy exit with credential-free signals and selects a passing node through the mihomo REST API.

## Manager's Notes

- No Google session, cookies, API keys, or credentials may be provided to or used by the checker. Signed-in browser region checks are forbidden.
- The checker must work from credential-free signals only: dummy-key Gemini API acceptance (400 good, 403 refused), supported-country check, IP ownership flags (hosting/proxy/mobile), and repeated latency/stability samples.
- Exact verification of AI Studio prompts is impossible without credentials; the service filters bad exits and cannot prove a prompt will succeed. This limit must be documented.
- Use only Python standard library plus PyYAML. No new dependencies, no external checker service.
- Target host is this machine. Per-user systemd units only; never system-wide.
- TUN stays off; proxy-only. Preserve the existing converter-only scope and locked config constraints.

<!-- These sections are unconditional per lint contract — DO NOT move back inside variants -->

## Local TODOs

- [x] Re-read AGENTS.md, docs/conventions.md, systemd/README.md and systemd/DECISIONS.md before editing
- [x] Design and write failing tests for the checker scoring and selection logic
- [x] Implement `proxy_checker.py` with stdlib + PyYAML only
- [x] Add per-user `proxy-check.service` and `proxy-check.timer` units
- [x] Update README.md, systemd/README.md, systemd/DECISIONS.md and docs/systemd-setup.md
- [x] Verify with py_compile, mihomo config test, offline smoke test, and task lint
- [x] Record evidence and complete the QA transition

## Acceptance Criteria

- [x] `proxy_checker.py` uses only stdlib + PyYAML and imports the existing converter for parsing
- [x] No Google credential, cookie, session, or API key is read, stored, or sent by the checker; only the local mihomo controller secret is read from the generated config and sent to localhost
- [x] Scoring uses the dummy-key Gemini API probe (400 pass, 403 refuse), country gate, IP ownership flags, and repeated latency samples
- [x] A passing node is selected through the mihomo REST API; no passing node leaves the current selection unchanged
- [x] Generated config keeps TUN off and proxy-only; `--per-proxy-ports` listeners are used for per-node checks
- [x] Per-user check timer fires on an interval beside the existing 6-hour generator
- [x] Documentation states the credential-free limits explicitly
- [x] `python3 -m py_compile proxy_checker.py proxy_converter.py` exits 0
- [x] Generated config passes `mihomo -t -f`
- [x] New tests pass with exit 0

## Verification Evidence

- **Test command:** rtk test python3 -m unittest discover -s tests -v
- **Expected result:** all checker unit tests pass with exit 0
- **Actual result:** `Ran 32 tests in 0.011s / OK`; 32 offline tests cover the Google probe verdict, country gate, IP flags, best-node selection, config loading, HTTP probe error path and REST selection with an injected fake opener plus HTTPError, unknown-country and robustness paths.
- **Exit code:** 0

> Verification runner rule: `[exact command]` is the complete underlying test command. The first verification run MUST use the `rtk test` prefix; record the exact prefixed command above. A raw rerun is allowed only after a failed RTK run for detailed diagnostics.

Additional commands, all run in `/home/mohammad/v2ray-to-subs` on 2026-12-07:

| # | Command | Expected | Actual | Exit code |
| --- | --- | --- | --- | --- |
| 1 | `rtk test python3 -m unittest discover -s tests -v` (RED, before implementation) | import failure | `FAILED (errors=1)`, module missing | 1 |
| 2 | `python3 -m py_compile proxy_converter.py proxy_checker.py` | no output | no output | 0 |
| 3 | offline generated config piped to `mihomo -t -f /dev/stdin` | config test successful | `configuration file /dev/stdin test is successful` | 0 |
| 4 | `systemd-analyze verify` on all five user units | no unit errors | only unrelated host `CPUAccounting` warnings | 0 |
| 5 | `grep -nE 'os\.environ|COOKIE|Token|api_key=|password=' proxy_checker.py` | no credential reads | `no credential reads found` | 0 |
| 6 | `git status --porcelain` | only task-owned paths | README, docs, systemd, checker, tests, task file and the new memory file | 0 |

Hotfix verification after QA rejection, all run in `/home/mohammad/v2ray-to-subs`:

| # | Command | Expected | Actual | Exit code |
| --- | --- | --- | --- | --- |
| 7 | `python3 -m py_compile proxy_checker.py proxy_converter.py` | no output | no output | 0 |
| 8 | `rtk test python3 -m unittest discover -s tests -v` | 30+ tests pass | `Ran 32 tests in 0.011s / OK` | 0 |
| 9 | `grep -nE 'os.environ,COOKIE,Token,api_key,password' proxy_checker.py` | no credential reads | `no credential reads` | 0 |
| 10 | `systemd-analyze verify` on the two new user units | no unit errors | only unrelated host `CPUAccounting` warnings | 0 |
| 11 | `grep -nE 'country-unknown|HTTPError' systemd/DECISIONS.md` | hotfix note present | line 30 present | 0 |

Review-fix note (docs only, appended after the reviewer verdict):

| # | Command | Expected | Actual | Exit code |
| --- | --- | --- | --- | --- |
| 12 | `grep -n 'No Google credential' tasks/qa/42-credential-free-ai-studio-checker.md` | 1 match | line 42 | 0 |
| 13 | `grep -n 'Ran 32 tests' tasks/qa/42-credential-free-ai-studio-checker.md` | 1 or more matches | lines 56 and 77 | 0 |
| 14 | `grep -n 'no Google credentials are used' systemd/DECISIONS.md` | 1 or more matches | line 27 | 0 |
| 15 | `python3 -m py_compile proxy_checker.py proxy_converter.py` | no output | no output | 0 |
| 16 | `rtk test python3 -m unittest discover -s tests -v` | 32 tests pass | `Ran 32 tests in 0.008s / OK` | 0 |
| 17 | `grep -n 'local mihomo controller secret' README.md systemd/README.md proxy_checker.py` | document confirmation | match only in `proxy_checker.py:6`; README and systemd README use equivalent wording and were not edited | 0 |

Rule-correction R1: the hotfix bash phase listed the test command without the `rtk test` prefix, which conflicts with the project verification rule. The underlying command is unchanged and was executed as `rtk test python3 -m unittest discover -s tests -v`.

Strict Tooling Gate: repo root `/home/mohammad/v2ray-to-subs`; marker scan list `requirements.txt`, `pyproject.toml`, `package.json`, `build.gradle.kts`; matched skills list empty; reason phrase: plain single-file Python converter plus checker, no framework marker, so the base `rtk test` suite plus `lint_task_file` is the gate.

Test-first note: the first test run failed for the intended reason (checker module absent). The fake HTTP response then lacked the optional `read(amt)` argument of a real response; the test fake was corrected, not the assertion. Final run is green with 32 tests (26 plus 6 regression).

## Definition of Done

The task is NOT done unless ALL of the following are true (unconditional, applies to every source type):

- [x] Build/Test/Lint pass with exit code 0
- [x] `lint_task_file` passes on the active task file
- [ ] `CHANGELOG.md` updated via Parse-Then-Append (N/A — file absent under the approved converter-only scope; recorded skip)
- [x] `testing-verification` applied and evidence recorded

> **Box-checking mandate:** During the implementation `<summary_phase>`, the Hands MUST check every `## Acceptance Criteria` and `## Definition of Done` box that is genuinely satisfied by the recorded `## Verification Evidence` — do NOT defer box-checking to a closure task. See `<hands_protocols>` for the authoritative instruction.

## QA Hotfix Checklist

- [x] Step 1: import `HTTPError` in `proxy_checker.py`
- [x] Step 2: handle `HTTPError` codes in `probe_url`
- [x] Step 3: fail closed on unknown country and harden latency, port, worker, timeout and sample parsing
- [x] Step 4: append regression tests for HTTPError, unknown country, google 403, bad latency and bad port
- [x] Step 5: clarify the no-credential docstring with the local controller secret exception
- [x] Bash phase: run compile, rtk test, credential grep and systemd verify
- [x] Documentation phase: append the ADR-004 hotfix note
- [x] Summary phase: check boxes, re-stage diff with explicit modified_files, and chain re-QA via brain_turn

## Risk & Rollback

- **Risk:** Credential-free signals cannot guarantee AI Studio access; a node may pass the score and still fail in the browser. Exit reputation can change between checks.
- **Rollback plan:** Remove the new checker script, tests, units and doc edits; keep the existing generator and mihomo service. No generated config schema changes are required.

---

## Execution Log & Reasoning

### Context and assumptions

- Re-read `AGENTS.md`, `docs/conventions.md`, `systemd/README.md` and `systemd/DECISIONS.md`. `DESIGN.md`, `docs/architecture.md` and `docs/data_model.md` are absent by design; skipped gracefully per the Absent-File Policy.
- Assumption A1: the published AI Studio available-regions list is broad, so the country gate uses a small conservative deny set overrideable with `--blocked-countries`. Recorded as a decision, not a claim of exact coverage.
- Assumption A2: the controller secret is taken from the generated config rather than a new unit environment variable, so no credential is added to the systemd units.
- The Manager's no-credentials constraint was stored in project memory under `project/ai_studio_check_no_credentials`.

### Research findings driving the design

- Signed-in browser checks are the only exact AI Studio region verdict, but they require a Google session and are forbidden.
- Installed mihomo v1.19.34 parses `expected-status`, `interval`, `timeout`, `lazy` and `max-failed-times`; it ignores `expected-body`, `exclude-body`, `http-method`, `check-method` and `expected-body-match` (verified by feeding invalid values and observing silent acceptance).
- Live probes through six sample exits showed anonymous AI Studio always redirects to sign-in, while the dummy-key Gemini API answers 400 on accepted exits and 403 on an exit Google refuses outright.

### Implementation

- Added `proxy_checker.py`: stdlib + PyYAML only. Two-stage scoring uses a cheap Google API probe on every mixed listener, then country gate, ip-api ownership flags and repeated latency samples on survivors. Selects the lowest-latency passing node through `PUT /proxies/PROXY`; leaves the current selection unchanged when no node passes.
- Added `tests/test_proxy_checker.py` with 26 offline unit tests using an injected fake opener, including error paths.
- Added `systemd/user/proxy-check.service` and `proxy-check.timer` (oneshot, every 10 minutes, persistent), per-user only, with no credential in the unit.
- Updated `README.md`, `systemd/README.md`, `systemd/DECISIONS.md` (ADR-004) and `docs/systemd-setup.md`, including the explicit limit that a passing score cannot prove AI Studio prompt success.
- Corrected a stale systemd doc line that claimed LAN off while the unit uses the default `--allow-lan`.

### Verification and evidence

- RED run failed with one import error before implementation; GREEN run passed all 26 tests with exit 0.
- `py_compile` exit 0; generated config with per-proxy listeners passed `mihomo -t -f /dev/stdin`; all five user units passed `systemd-analyze verify` with exit 0.
- Credential grep found no environment, cookie, token, API-key or password reads; only the literal dummy key `x` is sent.
- `git status --porcelain` showed only task-owned paths. No staging, commit, push or checkout was executed.

### QA and review chain

- First QA turn: `QA_REJECTED`. Findings F1 `probe_url` collapsed HTTPError 400/403 to status 0; F2 unknown country failed open; F3 non-numeric latency crashed `select_best`; F4 malformed listener port crashed `main`; F5 zero workers and negative timeout were accepted and no-pass returned 1; F6 the no-credential claim was overbroad because the local controller secret is sent to localhost; F7-F9 missing `check_node`, HTTPError and `main` tests.
- Hotfix applied from the QA-issued implementation block: HTTPError-first handling in `probe_url`, fail-closed `country-unknown`, safe latency and port parsing, clamped workers/timeout/samples, corrected docstring, and six regression tests. All five hotfix steps are checked above.
- Re-QA chained directly through `brain_turn`: `QA_PASSED`, all four original repros fixed, two low-risk test gaps noted (M1 happy-path `check_node`, M2 `main`/`load_controller`) without blocking the verdict.
- Code Reviewer turn: `APPROVED_WITH_CHANGES`. Low-severity findings R1 (credential wording too broad) and R2 (evidence count 26 versus 32). Doc-only fix applied to the acceptance line, evidence counts and ADR-004; no code changed.
- Final Code Reviewer turn: `PO_REVIEW_PENDING` with technical approval, no open issues. Manager closure gate pending; the task stays in `tasks/qa/`.

## Factual Git Diff

<!-- BEGIN_GIT_DIFF -->
```diff
diff --git a/.opencode/memory/project/ai_studio_check_no_credentials.md b/.opencode/memory/project/ai_studio_check_no_credentials.md
new file mode 100644
index 0000000..4007622
--- /dev/null
+++ b/.opencode/memory/project/ai_studio_check_no_credentials.md
@@ -0,0 +1,7 @@
+---
+tags: [ai-studio, checker, constraints, credentials]
+---
+
+# No Google session or credentials for AI Studio proxy checker
+
+Manager forbids providing a Google account session, cookies, API keys, or any credential to the AI Studio proxy checker. The checker must decide whether a proxy exit works with Google AI Studio from credential-free signals only. Signed-in browser region checks are out of scope.
diff --git a/README.md b/README.md
index 593f712..b2c9d89 100644
--- a/README.md
+++ b/README.md
@@ -115,6 +115,37 @@ Defaults remain gstatic and 204 for backward compatibility. `Auto` and
 `Fallback` check continuously every 120s (not lazily), so a node that stops
 working is replaced automatically; `Load Balance` checks every 60s.

+## Credential-free AI Studio exit checker
+
+`proxy_checker.py` is an optional companion that keeps mihomo on a proxy exit
+likely to work with Google AI Studio. It needs **no Google account, cookie,
+session, or API key**.
+
+```bash
+# Score exits and select the best passing node
+python3 proxy_checker.py --config ~/.config/mihomo/clash_config.yaml
+
+# Score only, without changing the mihomo selection
+python3 proxy_checker.py --config ~/.config/mihomo/clash_config.yaml --dry-run
+```
+
+It uses the per-proxy mixed listeners from `--per-proxy-ports` and scores every
+exit with a dummy-key Gemini API probe (400 accepted, 403 refused), a
+conservative country gate, `ip-api.com` hosting/proxy/mobile flags, and
+repeated latency samples. The lowest-latency passing node is selected through
+the mihomo REST API; when none pass, the current selection is unchanged.
+`--blocked-countries` overrides the country gate and `--allow-mobile` permits
+mobile exits.
+
+**Limit:** Google decides AI Studio availability for a signed-in account after
+the page loads. These signals filter bad exits but cannot prove that AI Studio
+opens or that a prompt succeeds. A signed-in browser check would be required
+for that, and it is deliberately not used here.
+
+With the per-user units installed, `proxy-check.timer` runs the checker every
+10 minutes while `proxy-gen.timer` regenerates the config every 6 hours. See
+`docs/systemd-setup.md`.
+
 ## Deduplication and multiple feeds

 The converter accepts one or more subscription URLs as positional arguments.
diff --git a/docs/systemd-setup.md b/docs/systemd-setup.md
index df95e91..02f1b00 100644
--- a/docs/systemd-setup.md
+++ b/docs/systemd-setup.md
@@ -19,7 +19,8 @@ with a local-only dashboard.
 | Mihomo config dir | `~/.config/mihomo` |
 | Clash output | `~/.config/mihomo/clash_config.yaml` |
 | Mihomo binary | `/usr/bin/mihomo` (resolved via `which mihomo`) |
-| Unit files (repo) | `systemd/user/proxy-gen.service`, `proxy-gen.timer`, `mihomo.service` |
+| Unit files (repo) | `systemd/user/proxy-gen.service`, `proxy-gen.timer`, `mihomo.service`, `proxy-check.service`, `proxy-check.timer` |
+| Checker script | `$HOME/v2ray-to-subs/proxy_checker.py` |
 | Unit files (runtime) | `~/.config/systemd/user/` |

 ## Install (per-user, no root)
@@ -28,21 +29,24 @@ with a local-only dashboard.
    ```bash
    mkdir -p ~/.config/mihomo
    ```
-2. Copy the three unit files into the user systemd directory:
+2. Copy the five unit files into the user systemd directory:
    ```bash
    mkdir -p ~/.config/systemd/user
    cp $HOME/v2ray-to-subs/systemd/user/proxy-gen.service ~/.config/systemd/user/
    cp $HOME/v2ray-to-subs/systemd/user/proxy-gen.timer ~/.config/systemd/user/
    cp $HOME/v2ray-to-subs/systemd/user/mihomo.service ~/.config/systemd/user/
+   cp $HOME/v2ray-to-subs/systemd/user/proxy-check.service ~/.config/systemd/user/
+   cp $HOME/v2ray-to-subs/systemd/user/proxy-check.timer ~/.config/systemd/user/
    ```
 3. Reload the user daemon:
    ```bash
    systemctl --user daemon-reload
    ```
-4. Enable and start the timer and mihomo service:
+4. Enable and start the timers and mihomo service:
    ```bash
    systemctl --user enable --now proxy-gen.timer
    systemctl --user enable --now mihomo.service
+   systemctl --user enable --now proxy-check.timer
    ```
 5. (Optional) Enable lingering so timers survive logout:
    ```bash
@@ -53,32 +57,37 @@ with a local-only dashboard.
 ## Verify

 ```bash
-# Compile check
+# Compile checks
 python3 -m py_compile $HOME/v2ray-to-subs/proxy_converter.py
+python3 -m py_compile $HOME/v2ray-to-subs/proxy_checker.py

 # CLI flag present
 python3 $HOME/v2ray-to-subs/proxy_converter.py --help | grep no-allow-lan

-# Dry generation (LAN off, TUN off)
+# Dry generation (LAN on by default, TUN off)
 python3 $HOME/v2ray-to-subs/proxy_converter.py --controller-secret 123456789 \
   --clash-out /tmp/proxy-gen-test-clash.yaml

+# Checker dry run (scores exits but does not change the mihomo selection)
+python3 $HOME/v2ray-to-subs/proxy_checker.py --config /tmp/proxy-gen-test-clash.yaml --dry-run
+
 # Unit validation
-systemd-analyze verify ~/.config/systemd/user/proxy-gen.service ~/.config/systemd/user/proxy-gen.timer ~/.config/systemd/user/mihomo.service
+systemd-analyze verify ~/.config/systemd/user/proxy-gen.service ~/.config/systemd/user/proxy-gen.timer ~/.config/systemd/user/mihomo.service ~/.config/systemd/user/proxy-check.service ~/.config/systemd/user/proxy-check.timer

 # Timer cadence
-systemctl --user list-timers proxy-gen.timer
+systemctl --user list-timers proxy-gen.timer proxy-check.timer

 # Confirm no system-wide install
-test ! -e /etc/systemd/system/proxy-gen.service && test ! -e /etc/systemd/system/mihomo.service && echo "no system units"
+test ! -e /etc/systemd/system/proxy-gen.service && test ! -e /etc/systemd/system/mihomo.service && test ! -e /etc/systemd/system/proxy-check.service && echo "no system units"
 ```

 ## Operations

-- **Timer status:** `systemctl --user status proxy-gen.timer`
-- **Service status:** `systemctl --user status proxy-gen.service` and `systemctl --user status mihomo.service`
+- **Timer status:** `systemctl --user status proxy-gen.timer` and `systemctl --user status proxy-check.timer`
+- **Service status:** `systemctl --user status proxy-gen.service`, `systemctl --user status proxy-check.service` and `systemctl --user status mihomo.service`
 - **Manual regeneration:** `systemctl --user start proxy-gen.service`
-- **Logs:** `journalctl --user -u proxy-gen.service -f` and `journalctl --user -u mihomo.service -f`
+- **Manual recheck:** `systemctl --user start proxy-check.service`
+- **Logs:** `journalctl --user -u proxy-gen.service -f`, `journalctl --user -u proxy-check.service -f` and `journalctl --user -u mihomo.service -f`
 - **Soft reload (no restart):** `systemctl --user reload mihomo.service` (sends SIGHUP)
 - **Dashboard:** http://127.0.0.1:9090/ui (secret `123456789`)

@@ -89,6 +98,8 @@ test ! -e /etc/systemd/system/proxy-gen.service && test ! -e /etc/systemd/system
 - Last selected proxy group/node is persisted via `profile.store-selected` (mihomo), surviving restarts.
 - Auto-reload after each generation is tolerant: if mihomo is inactive, the reload is ignored (no failure).
 - Zashboard dashboard is downloaded by mihomo on first start into `~/.config/mihomo/ui`.
+- The checker uses no Google credentials: a dummy-key Gemini API probe, country gate, IP ownership flags and repeated latency samples. It cannot prove a signed-in AI Studio prompt will succeed.
+- The checker reads the controller secret from the generated config and leaves the current mihomo selection unchanged when no exit passes.

 ## Troubleshooting

@@ -100,10 +111,10 @@ test ! -e /etc/systemd/system/proxy-gen.service && test ! -e /etc/systemd/system
 ## Rollback

 ```bash
-systemctl --user disable --now proxy-gen.timer mihomo.service
-rm -f ~/.config/systemd/user/proxy-gen.service ~/.config/systemd/user/proxy-gen.timer ~/.config/systemd/user/mihomo.service
+systemctl --user disable --now proxy-gen.timer proxy-check.timer mihomo.service
+rm -f ~/.config/systemd/user/proxy-gen.service ~/.config/systemd/user/proxy-gen.timer ~/.config/systemd/user/mihomo.service ~/.config/systemd/user/proxy-check.service ~/.config/systemd/user/proxy-check.timer
 systemctl --user daemon-reload
-# Optional: remove the CLI flag from proxy_converter.py if no longer needed
+# Optional: remove proxy_checker.py, its tests and docs if the generator alone is wanted
 ```

 ## Deb download links (reference)
diff --git a/proxy_checker.py b/proxy_checker.py
new file mode 100644
index 0000000..d549d76
--- /dev/null
+++ b/proxy_checker.py
@@ -0,0 +1,435 @@
+#!/usr/bin/env python3
+"""Credential-free proxy exit checker for mihomo.
+
+Scores every proxy exit through its own mixed listener, then selects a passing
+node in the mihomo PROXY group through the local REST API. No Google account,
+cookie, session, or API key is read or transmitted. Only the local mihomo controller secret from the generated config is sent to localhost.
+
+Signals are deliberately credential-free:
+
+* ``generativelanguage.googleapis.com/v1beta/models?pageSize=1&key=x`` answers
+  400 ("API key not valid") on an accepted exit and 403 on an exit Google
+  refuses outright. The literal ``x`` is a dummy value, not a credential.
+* Cloudflare trace supplies the exit country for a conservative country gate.
+* ip-api.com reports hosting/proxy/mobile flags to reject datacenter exits.
+* Repeated probes reject flaky exits and pick the lowest-latency survivor.
+
+These signals filter bad exits; they cannot prove that a signed-in AI Studio
+prompt will succeed. That verdict requires a Google session and is out of scope.
+
+Sibling docs: README.md | Decisions: systemd/DECISIONS.md
+"""
+
+from __future__ import annotations
+
+import argparse
+import json
+import logging
+import os
+import time
+import urllib.request
+from urllib.error import HTTPError
+from concurrent.futures import ThreadPoolExecutor, as_completed
+from typing import Any, Callable, Dict, List, Optional
+
+import yaml
+
+from proxy_converter import run as convert_run
+
+logger = logging.getLogger(__name__)
+
+# Dummy-key probe. 400 means the route reaches Google and the key is invalid;
+# 403 means Google refused the exit IP before evaluating the key.
+GOOGLE_API_PROBE_URL = (
+    "https://generativelanguage.googleapis.com/v1beta/models?pageSize=1&key=x"
+)
+CLOUDFLARE_TRACE_URL = "https://www.cloudflare.com/cdn-cgi/trace"
+IP_API_URL = (
+    "http://ip-api.com/json/"
+    "?fields=status,countryCode,isp,org,as,hosting,proxy,mobile,query"
+)
+
+# Exits in these countries were absent from the published AI Studio
+# available-regions list at research time. This is a conservative soft gate;
+# operators can override it with --blocked-countries.
+DEFAULT_BLOCKED_COUNTRIES = {"IR", "RU", "BY", "KP", "SY", "CU"}
+
+DEFAULT_CONFIG = os.path.expanduser("~/.config/mihomo/clash_config.yaml")
+
+
+def google_api_ok(status: int) -> bool:
+    """Return True only for the 400 answer that proves a usable route."""
+    return status == 400
+
+
+def trace_country(body: str) -> Optional[str]:
+    """Extract the two-letter ``loc`` value from a Cloudflare trace body."""
+    for line in (body or "").splitlines():
+        if line.startswith("loc="):
+            code = line.split("=", 1)[1].strip().upper()
+            return code or None
+    return None
+
+
+def is_blocked_country(
+    code: str, blocked: Optional[set] = None
+) -> bool:
+    """Return True when an exit country is in the blocked set."""
+    if not code:
+        return False
+    rules = DEFAULT_BLOCKED_COUNTRIES if blocked is None else blocked
+    return str(code).strip().upper() in rules
+
+
+def ip_flags_ok(data: Dict[str, Any], allow_mobile: bool = False) -> tuple:
+    """Return (ok, reason) for ip-api ownership flags.
+
+    A clean exit is not marked as hosting, proxy, or (by default) mobile, and
+    the lookup itself must have succeeded.
+    """
+    if str(data.get("status") or "") != "success":
+        return False, "status"
+    if data.get("hosting"):
+        return False, "hosting"
+    if data.get("proxy"):
+        return False, "proxy"
+    if data.get("mobile") and not allow_mobile:
+        return False, "mobile"
+    return True, ""
+
+
+def select_best(candidates: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
+    """Return the healthy candidate with the lowest recorded latency."""
+    healthy = [c for c in candidates if c.get("ok")]
+    if not healthy:
+        return None
+    def safe_latency(candidate):
+        try:
+            return float(candidate.get("latency_ms", 1 << 30))
+        except (ValueError, TypeError):
+            return float(1 << 30)
+
+    return min(healthy, key=safe_latency)
+
+
+def _usable_port(value: Any) -> Optional[int]:
+    """Return a valid TCP port or None for malformed config values."""
+    try:
+        port = int(value)
+    except (TypeError, ValueError):
+        return None
+    return port if 0 < port < 65536 else None
+
+
+def load_listeners(path: str) -> List[Dict[str, Any]]:
+    """Read the generated config and return its usable mixed listeners."""
+    try:
+        with open(path, "r", encoding="utf-8") as handle:
+            config = yaml.safe_load(handle) or {}
+    except (OSError, yaml.YAMLError) as exc:
+        logger.error("Cannot read config %s: %s", path, exc)
+        return []
+    listeners = config.get("listeners") or []
+    return [
+        item
+        for item in listeners
+        if isinstance(item, dict)
+        and item.get("proxy")
+        and _usable_port(item.get("port")) is not None
+    ]
+
+
+def _default_opener(proxies: Dict[str, str]):
+    return urllib.request.build_opener(urllib.request.ProxyHandler(proxies))
+
+
+def probe_url(
+    url: str,
+    port: int,
+    timeout: float = 8.0,
+    opener_factory: Optional[Callable] = None,
+) -> tuple:
+    """Fetch a URL through the mixed listener on ``port``.
+
+    Returns (status, body, latency_ms). Network failures return status 0.
+    The optional opener_factory keeps this function testable offline.
+    """
+    proxy_url = "http://127.0.0.1:%d" % int(port)
+    proxies = {"http": proxy_url, "https": proxy_url}
+    factory = opener_factory or _default_opener
+    req = urllib.request.Request(
+        url, headers={"User-Agent": "Mozilla/5.0", "Accept": "*/*"}
+    )
+    start = time.monotonic()
+    try:
+        with factory(proxies).open(req, timeout=timeout) as response:
+            body = response.read(8192).decode("utf-8", errors="replace")
+            status = int(getattr(response, "status", 0) or 0)
+    except HTTPError as exc:
+        # urllib raises for 400/403; these are verdicts, not transport failures.
+        body = exc.read(8192).decode("utf-8", errors="replace")
+        status = int(exc.code)
+    except Exception as exc:
+        logger.debug("Probe failed through port %d: %s", port, exc)
+        return 0, "", int((time.monotonic() - start) * 1000)
+    return status, body, int((time.monotonic() - start) * 1000)
+
+
+def check_node(
+    listener: Dict[str, Any],
+    timeout: float = 8.0,
+    samples: int = 2,
+    blocked_countries: Optional[set] = None,
+    allow_mobile: bool = False,
+    opener_factory: Optional[Callable] = None,
+) -> Dict[str, Any]:
+    """Run the full credential-free score for one listener."""
+    port = _usable_port(listener.get("port")) or 0
+    name = str(listener.get("proxy") or "")
+    latencies: List[int] = []
+    country = ""
+
+    for _ in range(max(1, int(samples))):
+        status, _body, ms = probe_url(
+            GOOGLE_API_PROBE_URL, port, timeout, opener_factory
+        )
+        if not google_api_ok(status):
+            return {
+                "proxy": name,
+                "port": port,
+                "ok": False,
+                "latency_ms": ms,
+                "country": "",
+                "reason": "google-api-status-%d" % status,
+            }
+        latencies.append(ms)
+
+        _status, trace, _ms = probe_url(
+            CLOUDFLARE_TRACE_URL, port, timeout, opener_factory
+        )
+        country = trace_country(trace) or ""
+        if is_blocked_country(country, blocked_countries):
+            return {
+                "proxy": name,
+                "port": port,
+                "ok": False,
+                "latency_ms": max(latencies),
+                "country": country,
+                "reason": "country-blocked",
+            }
+
+        status, body, _ms = probe_url(IP_API_URL, port, timeout, opener_factory)
+        if status != 200:
+            return {
+                "proxy": name,
+                "port": port,
+                "ok": False,
+                "latency_ms": max(latencies),
+                "country": country,
+                "reason": "ip-api-status-%d" % status,
+            }
+        try:
+            data = json.loads(body)
+        except (ValueError, TypeError):
+            return {
+                "proxy": name,
+                "port": port,
+                "ok": False,
+                "latency_ms": max(latencies),
+                "country": country,
+                "reason": "ip-api-invalid",
+            }
+        ok, reason = ip_flags_ok(data, allow_mobile=allow_mobile)
+        if not ok:
+            return {
+                "proxy": name,
+                "port": port,
+                "ok": False,
+                "latency_ms": max(latencies),
+                "country": country,
+                "reason": "ip-%s" % reason,
+            }
+        ip_country = str(data.get("countryCode") or "").upper()
+        if not country and not ip_country:
+            return {
+                "proxy": name,
+                "port": port,
+                "ok": False,
+                "latency_ms": max(latencies),
+                "country": "",
+                "reason": "country-unknown",
+            }
+        if is_blocked_country(ip_country, blocked_countries):
+            return {
+                "proxy": name,
+                "port": port,
+                "ok": False,
+                "latency_ms": max(latencies),
+                "country": ip_country or country,
+                "reason": "country-blocked",
+            }
+
+    return {
+        "proxy": name,
+        "port": port,
+        "ok": True,
+        "latency_ms": max(latencies),
+        "country": country,
+        "reason": "",
+    }
+
+
+def select_node(
+    controller: str,
+    secret: str,
+    name: str,
+    opener_factory: Optional[Callable] = None,
+) -> bool:
+    """Select ``name`` in the mihomo PROXY group through the REST API."""
+    url = controller.rstrip("/") + "/proxies/PROXY"
+    headers = {"Content-Type": "application/json"}
+    if secret:
+        headers["Authorization"] = "Bearer " + secret
+    req = urllib.request.Request(
+        url,
+        data=json.dumps({"name": name}).encode("utf-8"),
+        headers=headers,
+        method="PUT",
+    )
+    factory = opener_factory or (lambda: urllib.request.build_opener())
+    try:
+        with factory().open(req, timeout=5) as response:
+            response.read(256)
+    except Exception as exc:
+        logger.error("Cannot select node %s: %s", name, exc)
+        return False
+    return True
+
+
+def load_controller(path: str) -> tuple:
+    """Return (external-controller URL, secret) from the generated config."""
+    try:
+        with open(path, "r", encoding="utf-8") as handle:
+            config = yaml.safe_load(handle) or {}
+    except (OSError, yaml.YAMLError):
+        return "http://127.0.0.1:9090", ""
+    controller = str(config.get("external-controller") or "127.0.0.1:9090")
+    if not controller.startswith("http"):
+        controller = "http://" + controller
+    return controller, str(config.get("secret") or "")
+
+
+def generate_config(urls: List[str], out: str) -> int:
+    """Regenerate a TUN-off, per-proxy-listener config from public pools."""
+    return convert_run(
+        urls=urls,
+        clash_out=out,
+        tun_enabled=False,
+        unique_host=True,
+        per_proxy_ports=True,
+    )
+
+
+def main(argv: Optional[List[str]] = None) -> int:
+    """Run the two-stage score and select the best passing node."""
+    ap = argparse.ArgumentParser(description=__doc__)
+    ap.add_argument("--config", default=DEFAULT_CONFIG)
+    ap.add_argument("--controller", default="")
+    ap.add_argument("--urls", nargs="*", default=None)
+    ap.add_argument("--clash-out", default=None)
+    ap.add_argument("--timeout", type=float, default=8.0)
+    ap.add_argument("--samples", type=int, default=2)
+    ap.add_argument("--workers", type=int, default=20)
+    ap.add_argument("--blocked-countries", default="")
+    ap.add_argument("--allow-mobile", action="store_true")
+    ap.add_argument("--dry-run", action="store_true")
+    ap.add_argument("-v", "--verbose", action="store_true")
+    args = ap.parse_args(argv)
+    workers = max(1, int(args.workers))
+    timeout = max(1.0, float(args.timeout))
+    samples = max(1, int(args.samples))
+
+    logging.basicConfig(
+        level=logging.DEBUG if args.verbose else logging.INFO,
+        format="%(asctime)s - %(levelname)s - %(message)s",
+    )
+
+    out = args.clash_out or args.config
+    if args.urls:
+        rc = generate_config(args.urls, out)
+        if rc != 0:
+            logger.error("Config generation failed")
+            return 1
+
+    listeners = load_listeners(out)
+    if not listeners:
+        logger.error("No per-proxy listeners found in %s", out)
+        return 1
+
+    blocked = (
+        {c.strip().upper() for c in args.blocked_countries.split(",") if c.strip()}
+        if args.blocked_countries
+        else DEFAULT_BLOCKED_COUNTRIES
+    )
+
+    # Stage 1: one cheap Google API probe per listener drops dead or refused exits.
+    survivors: List[Dict[str, Any]] = []
+    with ThreadPoolExecutor(max_workers=workers) as pool:
+        futures = {
+            pool.submit(
+                probe_url, GOOGLE_API_PROBE_URL, int(item["port"]), timeout
+            ): item
+            for item in listeners
+        }
+        for future in as_completed(futures):
+            item = futures[future]
+            try:
+                status, _body, _ms = future.result()
+            except Exception as exc:
+                logger.debug("Probe task failed: %s", exc)
+                status = 0
+            if google_api_ok(status):
+                survivors.append(item)
+    logger.info("Google API pass: %d/%d listeners", len(survivors), len(listeners))
+
+    # Stage 2: country, ownership and stability checks on the survivors.
+    results: List[Dict[str, Any]] = []
+    with ThreadPoolExecutor(max_workers=workers) as pool:
+        futures = {
+            pool.submit(
+                check_node,
+                item,
+                timeout,
+                samples,
+                blocked,
+                args.allow_mobile,
+            ): item
+            for item in survivors
+        }
+        for future in as_completed(futures):
+            try:
+                results.append(future.result())
+            except Exception as exc:
+                logger.debug("Score task failed: %s", exc)
+
+    best = select_best(results)
+    if not best:
+        logger.warning("No passing exit found; current mihomo selection unchanged")
+        return 1
+    logger.info(
+        "Selected %s on port %d (%d ms, country %s)",
+        best["proxy"], best["port"], best["latency_ms"], best["country"] or "unknown",
+    )
+    if args.dry_run:
+        return 0
+
+    controller, secret = load_controller(out)
+    if args.controller:
+        controller = args.controller
+    if not select_node(controller, secret, best["proxy"]):
+        return 1
+    return 0
+
+
+if __name__ == "__main__":
+    raise SystemExit(main())
diff --git a/systemd/DECISIONS.md b/systemd/DECISIONS.md
index c109eed..aca3223 100644
--- a/systemd/DECISIONS.md
+++ b/systemd/DECISIONS.md
@@ -20,3 +20,11 @@
 - **Decision:** Add `--no-allow-lan` (store_false, dest=allow_lan) sharing the same destination. Default stays True for backward compatibility.
 - **Consequences:** Zero behavior change for existing callers; new flag enables loopback-only bind.
 - **Rollback:** Remove the new add_argument block.
+
+## 2026-12-07 ADR-004: Credential-free exit checker as a separate unit
+
+- **Context:** The operator requires a periodic service that keeps mihomo on a proxy exit likely to work with Google AI Studio, but forbids providing any Google session, cookie, API key, or credential. A signed-in browser region check is therefore impossible. Installed mihomo v1.19.34 also ignores body/method/header health-check keys, so mihomo cannot judge the country wall by itself.
+- **Decision:** Add `proxy_checker.py` and a per-user `proxy-check.service` plus a 10-minute timer. The checker scores each per-proxy mixed listener with a dummy-key Gemini API probe (400 pass, 403 refused), a conservative country gate, ip-api hosting/proxy/mobile flags, and repeated latency samples. It selects the lowest-latency passing node through the mihomo REST API, reading the controller secret from the generated config. No new dependencies and no Google credentials are used; only the local controller secret from the generated config is sent to localhost.
+- **Consequences:** Bad or refused exits are filtered automatically, but a passing score cannot prove that a signed-in AI Studio prompt will succeed; this limit is documented in README and task files. The checker adds periodic REST selection beside the existing 6-hour generator.
+- **Rollback:** Remove `proxy_checker.py`, its tests, the two new unit files, and this ADR; keep the existing generator and mihomo service unchanged.
+- **2026-12-07 hotfix:** `probe_url` now preserves HTTPError status codes so the 400 verdict is observable; the country gate fails closed on `country-unknown`, and latency, listener port, worker, timeout and sample parsing are hardened. Six regression tests cover these paths.
diff --git a/systemd/README.md b/systemd/README.md
index 55f4474..541aee6 100644
--- a/systemd/README.md
+++ b/systemd/README.md
@@ -2,9 +2,11 @@

 Owned files for per-user systemd units:

-- `proxy-gen.service` — oneshot config generator (LAN off, TUN off, secret baked).
+- `proxy-gen.service` — oneshot config generator (LAN on by default, TUN off, secret baked).
 - `proxy-gen.timer` — fires every 6 hours (OnBootSec 10min, OnUnitActiveSec 6h, Persistent).
 - `mihomo.service` — per-user mihomo runtime (local dashboard, HUP reload, stable cache).
+- `proxy-check.service` — oneshot exit checker; selects a passing node through the mihomo REST API.
+- `proxy-check.timer` — fires every 10 minutes (OnBootSec 15min, Persistent).

 ## Invariants

@@ -14,5 +16,8 @@ Owned files for per-user systemd units:
 - Last selected group/node persists across restarts via `store-selected` + `cache.db`.
 - Auto-reload after generation is tolerant (ignored if mihomo inactive).
 - Mihomo binary path resolved globally via `which mihomo` (currently `/usr/bin/mihomo`).
+- The checker uses no Google account, cookie, session, or API key; it reads the controller secret from the generated config.
+- The checker scores exits through the generated mixed listeners and leaves the current selection unchanged when none pass.
+- AI Studio prompt success cannot be proven without credentials; the checker filters bad exits only.

 See `docs/systemd-setup.md` for full install/verify/rollback steps.
diff --git a/systemd/user/proxy-check.service b/systemd/user/proxy-check.service
new file mode 100644
index 0000000..ab86759
--- /dev/null
+++ b/systemd/user/proxy-check.service
@@ -0,0 +1,15 @@
+# Purpose: score proxy exits with credential-free signals and select a passing node.
+# No credentials are read or stored; the checker uses a dummy-key Google API probe.
+# The controller secret is read from the generated config, not from this unit.
+[Unit]
+Description=Select a clean proxy exit for mihomo
+After=network-online.target mihomo.service
+Wants=network-online.target
+
+[Service]
+Type=oneshot
+WorkingDirectory=%h/v2ray-to-subs
+ExecStart=/usr/bin/python3 %h/v2ray-to-subs/proxy_checker.py --config %h/.config/mihomo/clash_config.yaml
+
+[Install]
+WantedBy=default.target
diff --git a/systemd/user/proxy-check.timer b/systemd/user/proxy-check.timer
new file mode 100644
index 0000000..b1c3ad3
--- /dev/null
+++ b/systemd/user/proxy-check.timer
@@ -0,0 +1,10 @@
+# Purpose: re-score proxy exits every 10 minutes so a passing node stays selected.
+# Persistent catches up after sleep or power off.
+[Timer]
+OnBootSec=15min
+OnUnitActiveSec=10min
+Persistent=true
+Unit=proxy-check.service
+
+[Install]
+WantedBy=timers.target
diff --git a/tests/test_proxy_checker.py b/tests/test_proxy_checker.py
new file mode 100644
index 0000000..d3c8bf0
--- /dev/null
+++ b/tests/test_proxy_checker.py
@@ -0,0 +1,341 @@
+"""Unit tests for the credential-free AI Studio proxy checker.
+
+These tests avoid live network access. HTTP calls are simulated with a small
+fake opener injected through the opener_factory parameter, so the scoring and
+selection logic can be verified deterministically.
+"""
+
+import io
+import json
+import os
+import tempfile
+import unittest
+from urllib.error import HTTPError, URLError
+
+import yaml
+
+import proxy_checker
+
+
+class FakeResponse:
+    def __init__(self, status, body=b""):
+        self.status = status
+        self.body = body
+
+    def read(self, amt=None):
+        if amt is None:
+            return self.body
+        return self.body[:amt]
+
+    def __enter__(self):
+        return self
+
+    def __exit__(self, *args):
+        return False
+
+
+class FakeOpener:
+    def __init__(self, response=None, error=None):
+        self.response = response
+        self.error = error
+        self.request = None
+        self.timeout = None
+
+    def open(self, request, timeout=None):
+        self.request = request
+        self.timeout = timeout
+        if self.error:
+            raise self.error
+        return self.response
+
+
+class GoogleApiProbeTests(unittest.TestCase):
+    def test_google_api_ok_accepts_400(self):
+        self.assertTrue(proxy_checker.google_api_ok(400))
+
+    def test_google_api_ok_rejects_403(self):
+        self.assertFalse(proxy_checker.google_api_ok(403))
+
+    def test_google_api_ok_rejects_500(self):
+        self.assertFalse(proxy_checker.google_api_ok(500))
+
+    def test_google_api_ok_rejects_timeout_zero(self):
+        self.assertFalse(proxy_checker.google_api_ok(0))
+
+
+class CountryGateTests(unittest.TestCase):
+    def test_trace_country_parses_loc(self):
+        self.assertEqual(proxy_checker.trace_country("ip=1.2.3.4\nloc=DE\n"), "DE")
+
+    def test_trace_country_missing_returns_none(self):
+        self.assertIsNone(proxy_checker.trace_country("ip=1.2.3.4\n"))
+
+    def test_is_blocked_country_default_set(self):
+        self.assertTrue(proxy_checker.is_blocked_country("IR"))
+        self.assertFalse(proxy_checker.is_blocked_country("DE"))
+
+    def test_is_blocked_country_custom_set(self):
+        blocked = {"US"}
+        self.assertTrue(proxy_checker.is_blocked_country("US", blocked))
+        self.assertFalse(proxy_checker.is_blocked_country("DE", blocked))
+
+
+class IpFlagsTests(unittest.TestCase):
+    def test_ip_flags_ok_residential_passes(self):
+        data = {"status": "success", "hosting": False, "proxy": False, "mobile": False}
+        ok, reason = proxy_checker.ip_flags_ok(data)
+        self.assertTrue(ok)
+        self.assertEqual(reason, "")
+
+    def test_ip_flags_ok_hosting_rejected(self):
+        data = {"status": "success", "hosting": True, "proxy": False, "mobile": False}
+        ok, reason = proxy_checker.ip_flags_ok(data)
+        self.assertFalse(ok)
+        self.assertIn("hosting", reason)
+
+    def test_ip_flags_ok_proxy_rejected(self):
+        data = {"status": "success", "hosting": False, "proxy": True, "mobile": False}
+        ok, reason = proxy_checker.ip_flags_ok(data)
+        self.assertFalse(ok)
+        self.assertIn("proxy", reason)
+
+    def test_ip_flags_ok_mobile_rejected_by_default(self):
+        data = {"status": "success", "hosting": False, "proxy": False, "mobile": True}
+        ok, _ = proxy_checker.ip_flags_ok(data)
+        self.assertFalse(ok)
+
+    def test_ip_flags_ok_mobile_allowed_when_configured(self):
+        data = {"status": "success", "hosting": False, "proxy": False, "mobile": True}
+        ok, _ = proxy_checker.ip_flags_ok(data, allow_mobile=True)
+        self.assertTrue(ok)
+
+    def test_ip_flags_ok_failed_status_rejected(self):
+        data = {"status": "fail", "hosting": False, "proxy": False, "mobile": False}
+        ok, reason = proxy_checker.ip_flags_ok(data)
+        self.assertFalse(ok)
+        self.assertIn("status", reason)
+
+    def test_ip_flags_ok_missing_fields_rejected(self):
+        ok, reason = proxy_checker.ip_flags_ok({})
+        self.assertFalse(ok)
+        self.assertIn("status", reason)
+
+
+class SelectionTests(unittest.TestCase):
+    def test_select_best_picks_lowest_latency(self):
+        candidates = [
+            {"proxy": "slow", "port": 18000, "ok": True, "latency_ms": 800},
+            {"proxy": "fast", "port": 18001, "ok": True, "latency_ms": 120},
+        ]
+        best = proxy_checker.select_best(candidates)
+        self.assertEqual(best["proxy"], "fast")
+
+    def test_select_best_ignores_failed_nodes(self):
+        candidates = [
+            {"proxy": "dead", "port": 18000, "ok": False, "latency_ms": 1},
+            {"proxy": "live", "port": 18001, "ok": True, "latency_ms": 900},
+        ]
+        best = proxy_checker.select_best(candidates)
+        self.assertEqual(best["proxy"], "live")
+
+    def test_select_best_empty_returns_none(self):
+        self.assertIsNone(proxy_checker.select_best([]))
+
+
+class ConfigLoadingTests(unittest.TestCase):
+    def test_load_listeners_reads_config(self):
+        config = {
+            "mixed-port": 0,
+            "listeners": [
+                {"name": "pp1", "type": "mixed", "port": 18000, "proxy": "n0"}
+            ],
+        }
+        fd, path = tempfile.mkstemp(suffix=".yaml")
+        try:
+            with os.fdopen(fd, "w", encoding="utf-8") as handle:
+                yaml.safe_dump(config, handle)
+            listeners = proxy_checker.load_listeners(path)
+            self.assertEqual(len(listeners), 1)
+            self.assertEqual(listeners[0]["proxy"], "n0")
+        finally:
+            os.unlink(path)
+
+    def test_load_listeners_missing_file_returns_empty(self):
+        self.assertEqual(proxy_checker.load_listeners("/nonexistent/config.yaml"), [])
+
+    def test_load_listeners_without_key_returns_empty(self):
+        fd, path = tempfile.mkstemp(suffix=".yaml")
+        try:
+            with os.fdopen(fd, "w", encoding="utf-8") as handle:
+                yaml.safe_dump({"mixed-port": 0}, handle)
+            self.assertEqual(proxy_checker.load_listeners(path), [])
+        finally:
+            os.unlink(path)
+
+
+class ProbeTests(unittest.TestCase):
+    def test_probe_url_returns_status_and_body(self):
+        opener = FakeOpener(FakeResponse(400, b"API key not valid"))
+        status, body, latency = proxy_checker.probe_url(
+            "https://example.invalid",
+            18000,
+            timeout=1,
+            opener_factory=lambda proxies: opener,
+        )
+        self.assertEqual(status, 400)
+        self.assertIn("API key", body)
+        self.assertGreaterEqual(latency, 0)
+
+    def test_probe_url_error_returns_zero(self):
+        opener = FakeOpener(error=URLError("timeout"))
+        status, body, latency = proxy_checker.probe_url(
+            "https://example.invalid",
+            18000,
+            timeout=1,
+            opener_factory=lambda proxies: opener,
+        )
+        self.assertEqual(status, 0)
+        self.assertEqual(body, "")
+        self.assertGreaterEqual(latency, 0)
+
+
+class ApiSelectionTests(unittest.TestCase):
+    def test_select_node_sends_put_with_name(self):
+        opener = FakeOpener(FakeResponse(204))
+        ok = proxy_checker.select_node(
+            "http://127.0.0.1:9090",
+            "",
+            "node-a",
+            opener_factory=lambda: opener,
+        )
+        self.assertTrue(ok)
+        self.assertEqual(opener.request.get_method(), "PUT")
+        self.assertEqual(json.loads(opener.request.data.decode("utf-8")), {"name": "node-a"})
+
+    def test_select_node_adds_auth_header_when_secret_set(self):
+        opener = FakeOpener(FakeResponse(204))
+        proxy_checker.select_node(
+            "http://127.0.0.1:9090",
+            "secret",
+            "node-b",
+            opener_factory=lambda: opener,
+        )
+        self.assertEqual(opener.request.get_header("Authorization"), "Bearer secret")
+
+    def test_select_node_error_returns_false(self):
+        opener = FakeOpener(error=URLError("refused"))
+        ok = proxy_checker.select_node(
+            "http://127.0.0.1:9090",
+            "",
+            "node-c",
+            opener_factory=lambda: opener,
+        )
+        self.assertFalse(ok)
+
+
+class RoutingOpener:
+    """Return a different fake response for each probe URL."""
+
+    def __init__(self, responses):
+        self.responses = responses
+
+    def open(self, request, timeout=None):
+        url = request.full_url
+        if "generativelanguage" in url:
+            return self.responses.get("google", FakeResponse(400, b"{}"))
+        if "cloudflare" in url:
+            return self.responses.get("trace", FakeResponse(200, b"loc=DE\n"))
+        if "ip-api" in url:
+            return self.responses.get(
+                "ip",
+                FakeResponse(
+                    200,
+                    b'{"status":"success","hosting":false,"proxy":false,"mobile":false}',
+                ),
+            )
+        return FakeResponse(200, b"")
+
+
+class ProbeHttpErrorTests(unittest.TestCase):
+    def test_probe_url_http_400_returns_400(self):
+        error = HTTPError("https://x", 400, "bad request", {}, io.BytesIO(b"nope"))
+        opener = FakeOpener(error=error)
+        status, body, latency = proxy_checker.probe_url(
+            "https://example.invalid",
+            18000,
+            timeout=1,
+            opener_factory=lambda proxies: opener,
+        )
+        self.assertEqual(status, 400)
+        self.assertEqual(body, "nope")
+        self.assertGreaterEqual(latency, 0)
+
+    def test_probe_url_http_403_returns_403(self):
+        error = HTTPError("https://x", 403, "forbidden", {}, io.BytesIO(b"blocked"))
+        opener = FakeOpener(error=error)
+        status, body, _latency = proxy_checker.probe_url(
+            "https://example.invalid",
+            18000,
+            timeout=1,
+            opener_factory=lambda proxies: opener,
+        )
+        self.assertEqual(status, 403)
+        self.assertEqual(body, "blocked")
+
+
+class CheckNodeTests(unittest.TestCase):
+    def test_check_node_unknown_country_fails_closed(self):
+        opener = RoutingOpener(
+            {
+                "trace": FakeResponse(200, b"ip=1.2.3.4\n"),
+                "ip": FakeResponse(
+                    200,
+                    b'{"status":"success","hosting":false,"proxy":false,"mobile":false}',
+                ),
+            }
+        )
+        result = proxy_checker.check_node(
+            {"port": 18000, "proxy": "n0"},
+            samples=1,
+            opener_factory=lambda proxies: opener,
+        )
+        self.assertFalse(result["ok"])
+        self.assertEqual(result["reason"], "country-unknown")
+
+    def test_check_node_google_403_returns_status_reason(self):
+        error = HTTPError("https://x", 403, "forbidden", {}, io.BytesIO(b"blocked"))
+        opener = FakeOpener(error=error)
+        result = proxy_checker.check_node(
+            {"port": 18000, "proxy": "n0"},
+            samples=1,
+            opener_factory=lambda proxies: opener,
+        )
+        self.assertFalse(result["ok"])
+        self.assertEqual(result["reason"], "google-api-status-403")
+
+
+class RobustnessTests(unittest.TestCase):
+    def test_select_best_with_text_latency_does_not_raise(self):
+        candidates = [{"proxy": "n0", "port": 18000, "ok": True, "latency_ms": "slow"}]
+        best = proxy_checker.select_best(candidates)
+        self.assertEqual(best["proxy"], "n0")
+
+    def test_load_listeners_drops_non_integer_port(self):
+        config = {
+            "listeners": [
+                {"name": "pp1", "type": "mixed", "port": 18000, "proxy": "ok"},
+                {"name": "pp2", "type": "mixed", "port": "abc", "proxy": "bad"},
+            ]
+        }
+        fd, path = tempfile.mkstemp(suffix=".yaml")
+        try:
+            with os.fdopen(fd, "w", encoding="utf-8") as handle:
+                yaml.safe_dump(config, handle)
+            listeners = proxy_checker.load_listeners(path)
+            self.assertEqual([item["proxy"] for item in listeners], ["ok"])
+        finally:
+            os.unlink(path)
+
+
+if __name__ == "__main__":
+    unittest.main()
```
<!-- END_GIT_DIFF -->

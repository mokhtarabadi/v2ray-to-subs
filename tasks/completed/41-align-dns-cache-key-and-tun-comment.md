# Task 41: Align DNS cache key and TUN stack comment with current mihomo docs

**File:** `tasks/completed/41-align-dns-cache-key-and-tun-comment.md`
**Source:** manager
**Type:** improvement
**Status:** closed
**Submitted:** 2026-12-06T13:39:33Z
**Started:** 2026-12-06T13:27:03Z

## Source Context

### Variant C: Manager (manager)

## Goal

Replace the dead `dns.cache-size` key with `dns.cache-max-size` and correct the stale TUN stack comment so generated config and code comments match current mihomo docs. There is no intended runtime behavior change: the default cache size is already 4096, and `gvisor` stays a valid stack.

## Manager's Notes

- Autopilot mode locked for this task.
- Scope is two edits in `proxy_converter.py` only; no new flags and no other documentation rewrites.
- Audit evidence from 2026-12-06: `mihomo -t` ignores `cache-size` but parses `cache-max-size` as an int; all four TUN stacks pass validation on installed v1.19.34.
- Do not change the `tun.stack` value itself; `gvisor` is an intentional compatibility choice for older v1.19.27 servers.
- Zero-Autonomous-Commit applies. No `git add`, `git commit`, `git push`, or direct staging.

<!-- These sections are unconditional per lint contract — DO NOT move back inside variants -->

## Local TODOs

- [x] Re-read `AGENTS.md` and `docs/conventions.md` before editing
- [x] Replace `cache-size` with `cache-max-size` in the generated DNS block
- [x] Rewrite the TUN stack comment so it no longer claims `mips` is invalid
- [x] Verify syntax, offline generation, and mihomo config validation
- [x] Record evidence and complete the QA transition

## Acceptance Criteria

- [x] Generated config emits `dns.cache-max-size: 4096` and no `dns.cache-size`
- [x] TUN comment states `gvisor` is a valid compatibility choice, not that `mips` is invalid
- [x] `tun.stack` stays `gvisor` and `tun.enable` stays false by default
- [x] `python3 -m py_compile proxy_converter.py` exits 0
- [x] Generated config passes `mihomo -t -f`
- [x] Worktree changes are limited to `proxy_converter.py` and the active task file

## Verification Evidence

- **Test command:** rtk test python3 -m py_compile proxy_converter.py
- **Expected result:** syntax check passes with exit 0
- **Actual result:** `rtk test python3 -m py_compile proxy_converter.py` → no output, syntax check passed
- **Exit code:** 0

> Verification runner rule: `[exact command]` is the complete underlying test command. The first verification run MUST use the `rtk test` prefix; record the exact prefixed command above. A raw rerun is allowed only after a failed RTK run for detailed diagnostics.

Additional commands, all run in `/home/mohammad/v2ray-to-subs` on 2026-12-06:

| # | Command | Expected | Actual | Exit code |
| --- | --- | --- | --- | --- |
| 1 | `grep -n -F 'cache-size' proxy_converter.py` (pre-edit) | one hit at L1556 | one hit at L1556 | 0 |
| 2 | `grep -n 'stack' proxy_converter.py` (pre-edit) | gvisor line present | gvisor at L1582 plus stale comment | 0 |
| 3 | `grep -n -F 'cache-max-size' proxy_converter.py` | one hit | one hit at L1556 | 0 |
| 4 | `grep -n -F '"cache-size"' proxy_converter.py` | no match | no match | 1 |
| 5 | `git diff -- proxy_converter.py` | one key rename plus comment rewrite | exactly those two hunks | 0 |
| 6 | `grep -n 'compatibility choice' proxy_converter.py` | one hit | one hit at L1579 | 0 |
| 7 | `grep -n 'mips is only valid' proxy_converter.py` | no match | no match | 1 |
| 8 | `python3 -c "$GEN" | grep -F 'cache-max-size'` | `cache-max-size: 4096` | `cache-max-size: 4096` | 0 |
| 9 | `python3 -c "$GEN" | grep -E '^[[:space:]]+cache-size:'` | no match | no match | 1 |
| 10 | `python3 -c "…generate_clash_config([]); print(c['tun']['stack'], c['tun']['enable'])"` | `gvisor False` | `gvisor False` | 0 |
| 11 | `which mihomo` | binary path | `/usr/bin/mihomo` | 0 |
| 12 | `python3 -c "$GEN" | mihomo -t -f /dev/stdin` | config test successful | `configuration file /dev/stdin test is successful` | 0 |
| 13 | `git status --porcelain` | only the two task-owned paths | `M proxy_converter.py`, `?? tasks/in-progress/41-align-dns-cache-key-and-tun-comment.md` | 0 |

`$GEN` is `from proxy_converter import ConfigGenerator; import yaml; c=ConfigGenerator(tun_enabled=False).generate_clash_config([]); print(yaml.safe_dump(c, sort_keys=False))`. Every generation check streamed stdout; no file was created by python or shell.

Strict Tooling Gate: repo root `/home/mohammad/v2ray-to-subs`; marker scan list `requirements.txt`, `pyproject.toml`, `package.json`, `build.gradle.kts`; matched skills list empty; reason phrase: single-file Python converter with no framework marker, so the base `rtk test` suite plus `lint_task_file` is the gate.

Test-first note: trivial-change exemption applies. The edit is a config-key rename with zero behavior delta (4096 is the installed default) plus a comment correction, so no new test file was added and no existing suite was altered.

Task-file lint: `lint_task_file` on `tasks/in-progress/41-align-dns-cache-key-and-tun-comment.md` first flagged a header path mismatch after `claim_next` moved the file; the `**File:**` header was corrected to `tasks/in-progress/...` and the rerun passed with exit 0.

## Definition of Done

The task is NOT done unless ALL of the following are true (unconditional, applies to every source type):

- [x] Build/Test/Lint pass with exit code 0
- [x] `lint_task_file` passes on the active task file
- [ ] `CHANGELOG.md` updated via Parse-Then-Append — not applicable: file absent under the approved converter-only scope, Manager approved no new file (Assumption A1)
- [x] `testing-verification` applied and evidence recorded

> **Box-checking mandate:** During the implementation `<summary_phase>`, the Hands MUST check every `## Acceptance Criteria` and `## Definition of Done` box that is genuinely satisfied by the recorded `## Verification Evidence` — do NOT defer box-checking to a closure task.

## Risk & Rollback

- **Risk:** A wrong key name could be silently ignored again; validation must prove the new key is parsed, not merely accepted.
- **Rollback plan:** Revert the two edits in `proxy_converter.py`; no generated config or systemd unit changes are involved.

---

## Execution Log & Reasoning

### Context and assumptions

- Re-read `AGENTS.md`, `docs/conventions.md`, and `.opencode/memory/index.md`. The memory entry on config cleanup was already in context and did not conflict with this change. `DESIGN.md`, `docs/architecture.md`, and `docs/data_model.md` are absent by design (no frontend, no separate architecture or data-model docs); skipped gracefully per the Absent-File Policy.
- Assumption A1: the approved plan's `CHANGELOG.md` note means no new file is created, following the completed-task precedent where the file is absent under converter-only scope. Recorded as an explicit decision, not a silent skip.
- Assumption A2: `gvisor` stays as `tun.stack` even though current mihomo docs recommend `mips`, because the value was chosen for older v1.19.27 servers and is valid on v1.19.34.

### Rule-violation self-correction

- The first implementation XML told the Hands to generate a YAML fixture with `python3` into `/tmp/mihomo-test.yaml`. That breaks `docs/conventions.md:47,50` and `AGENTS.md` "Edit Tool Discipline" (no python or shell file creation; shell read-only for file content). The Hands halted with a rule-violation warning before any code change.
- The Manager locked autopilot and instructed self-correction through the Brain. The Brain reissued the XML with a stdout-only pipeline into `mihomo -t -f /dev/stdin` and no backup file. All execution used the corrected XML.

### Implementation

- `proxy_converter.py:1556`: `"cache-size": MIHOMO_CACHE_SIZE` → `"cache-max-size": MIHOMO_CACHE_SIZE`. The constant at `proxy_converter.py:188` stays 4096. Only the key changed; no other DNS field was touched.
- `proxy_converter.py:1579-1581`: replaced the three-line comment claiming `mips` is invalid with two lines stating `gvisor` is a compatibility choice for older v1.19.27 servers and that all stacks validate on installed v1.19.34. The `"stack": "gvisor"` value is unchanged.
- No component subdirectories exist, so no sibling `README.md` / `DECISIONS.md` pairs apply (`docs/conventions.md:72`). No domain contract or architectural invariant changed.

### Verification and evidence

- `rtk test python3 -m py_compile proxy_converter.py` exited 0 as the mandatory first verification run.
- Generated YAML streamed to stdout contains `cache-max-size: 4096` and no bare `cache-size:` key; `tun.stack` is `gvisor` and `tun.enable` is `False`.
- `python3 -c ... | mihomo -t -f /dev/stdin` on mihomo v1.19.34 reported `configuration file /dev/stdin test is successful`, exit 0. No file was created by python or shell at any point.
- `git status --porcelain` showed only `proxy_converter.py` and this task file. No staging, commit, push, or checkout was executed.

### QA and review chain

- QA Engineer turn: `QA_PASSED`, citing `proxy_converter.py:1556` and `proxy_converter.py:1579`. Evidence accepted: new key parses, old key gone, validation passes, no extra change.
- Code Reviewer turn: `PO_REVIEW_PENDING`, technical approval with no blocking issue. Two low-clarity notes only: "all stacks" could be read as including invalid names, and the evidence table still names the in-progress path after the move to `tasks/qa/`. No fix required; both are non-blocking suggestions.
- Task file remains in `tasks/qa/` awaiting the Manager's closure word. No commit was made.

### Closure acceptance 2026-12-06

- Manager accept quote: `Approved for closure`, from the question-tool answer to `Approve for closure` = `Approved for closure`.
- QA verdict: `QA_PASSED`.
- Review verdict: `PO_REVIEW_PENDING`.
- Feature message: `fix: align dns cache key and tun comment with mihomo docs`.

## Factual Git Diff

<!-- BEGIN_GIT_DIFF -->
```diff
diff --git a/proxy_converter.py b/proxy_converter.py
index 214a750..29246d6 100644
--- a/proxy_converter.py
+++ b/proxy_converter.py
@@ -1553,7 +1553,7 @@ class ConfigGenerator:
                 "listen": "127.0.0.1:1053",
                 "ipv6": False,
                 "cache-algorithm": "arc",
-                "cache-size": MIHOMO_CACHE_SIZE,
+                "cache-max-size": MIHOMO_CACHE_SIZE,
                 "enhanced-mode": "fake-ip",
                 "fake-ip-range": "198.18.0.1/16",
                 "fake-ip-filter-mode": "blacklist",
@@ -1576,9 +1576,8 @@ class ConfigGenerator:
                 # steered into this device by external policy routing
                 # (nft mark + ip rule, see tailnet setup scripts).
                 "enable": self.tun_enabled,
-                # gvisor is accepted by mihomo v1.19.x (the installed build);
-                # mips is only valid in newer releases and makes mihomo abort
-                # config parsing with "invalid tun stack" even when TUN is off.
+                # gvisor is kept as a valid compatibility choice for older v1.19.27 servers;
+                # all stacks pass validation on installed v1.19.34 when TUN is off.
                 "stack": "gvisor",
                 "device": "mihomo",
                 "auto-route": False,
```
<!-- END_GIT_DIFF -->

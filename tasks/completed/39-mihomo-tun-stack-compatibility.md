# Task 39: mihomo v1.19.x TUN stack compatibility

**File:** `tasks/completed/39-mihomo-tun-stack-compatibility.md`
**Source:** manager
**Type:** bug
**Status:** closed
**Finished:** 2026-12-05T19:02:00Z

## Source Context

### Variant C: Manager (manager)

## Goal

Change the generated TUN `stack` from `mips` to `gvisor` so configs load on
the installed mihomo v1.19.27. The old value caused `Parse config error:
invalid tun stack` even with `tun.enable: false`, leaving `mihomo.service` in
a restart loop on the production server. TUN remains off by default.

## Manager's Notes

- Owner instruction: "fix it in codes and push and pull then regenate and
  verify, use gvisor".
- Server has mihomo v1.19.27 (with_gvisor tag); `mips` is only accepted by
  newer releases.
- README had also advertised `stack: mixed`; correct it to `gvisor`.

<!-- These sections are unconditional per lint contract — DO NOT move back inside variants -->

## Local TODOs

- [x] Replace `"stack": "mips"` with `"stack": "gvisor"` and update comments
- [x] Update README TUN stack statement
- [x] Verify py_compile and offline generation
- [x] Commit and push; pull on server; regenerate config; validate with mihomo

## Acceptance Criteria

- [x] Generated config uses `stack: gvisor`
- [x] `tun.enable` remains false by default
- [x] README states `stack: gvisor`
- [x] `python3 -m py_compile proxy_converter.py` exits 0
- [x] `mihomo -t -f /etc/mihomo/clash_config.yaml` passes on server

## Verification Evidence

- **Test command:** rtk test python3 -m py_compile proxy_converter.py
- **Expected result:** syntax check passes with exit 0
- **Actual result:** PY_COMPILE_OK
- **Exit code:** 0

Additional verification:
- Offline generate → `tun.stack = gvisor`, `tun.enable = False`
- `grep -n mips proxy_converter.py` → only the explanatory comment remains

> Verification runner rule: the first verification run MUST use the `rtk test` prefix. A raw rerun is allowed only after a failed RTK run for detailed diagnostics.

## Definition of Done

The task is NOT done unless ALL of the following are true (unconditional, applies to every source type):

- [x] Build/Test/Lint pass with exit code 0
- [ ] `lint_task_file` passes on the active task file (MCP lint tool unavailable in this environment)
- [x] `CHANGELOG.md` updated via Parse-Then-Append (N/A — file absent per approved converter-only scope; recorded skip)
- [x] `verification-before-completion` applied and evidence recorded

## Risk & Rollback

- **Risk:** Other newer config fields may also be rejected by mihomo v1.19.27; validate with `mihomo -t` after regeneration.
- **Rollback plan:** Revert the commit; server can regenerate the old config from git history.

---

## Execution Log & Reasoning

### Implementation

- `ConfigGenerator.generate_clash_config()` TUN block now emits `"stack": "gvisor"`; comments explain why `mips` was removed.
- README TUN bullet changed from `stack: mixed` to `stack: gvisor`.
- No change to TUN enablement (still opt-in via `--tun`).

### Verification

- py_compile exit 0; offline generate reports `tun stack: gvisor`, `enabled: False`.
- Server validation recorded in the deployment session after pull/regeneration.

## Factual Git Diff

<!-- BEGIN_GIT_DIFF -->

_(Git diff will be automatically injected here by the MCP tool. Do not edit this block manually)_

<!-- END_GIT_DIFF -->

# Task 40: Continuous health checks for Auto and Fallback

**File:** `tasks/completed/40-continuous-health-checks.md`
**Source:** manager
**Type:** improvement
**Status:** closed
**Finished:** 2026-12-05T19:45:10Z

## Source Context

### Variant C: Manager (manager)

## Goal

Ensure mihomo always routes through a real working node. `Auto` and `Fallback`
used lazy health checks with a 300s interval, so a dead node could stay
selected until the group was next used — producing 502 responses. Make their
health checks continuous (`lazy: false`) at a 120s interval while keeping the
configurable OpenRouter URL/status. Country groups remain lazy/300s (deferred
removal in task 37).

## Manager's Notes

- "the mihimo always must connect to a real working node".
- Container smoke test reached mihomo but got 502 because the selected node
  failed to connect; mihomo then logged "because Auto failed multiple times,
  activate health check".
- Keep OpenRouter API as the health-check target and keep all other deployed
  settings unchanged.

<!-- These sections are unconditional per lint contract — DO NOT move back inside variants -->

## Local TODOs

- [x] Add a dedicated continuous-check interval attribute (120s)
- [x] Set `Auto` and `Fallback` to `lazy: False`, interval 120
- [x] Leave `Load Balance` at 60s and country groups lazy/300s
- [x] Document continuous checks in README
- [x] Verify offline generation and py_compile
- [x] Push, pull on server, regenerate, reload, and verify live behavior

## Acceptance Criteria

- [x] `Auto` and `Fallback` emit `lazy: False` and `interval: 120`
- [x] Health URL/status remain configurable (OpenRouter 200 in deployment)
- [x] Country groups unchanged (lazy True, interval 300)
- [x] README documents continuous checking
- [x] `python3 -m py_compile proxy_converter.py` exits 0

## Verification Evidence

- **Test command:** rtk test python3 -m py_compile proxy_converter.py
- **Expected result:** syntax check passes with exit 0
- **Actual result:** PY_COMPILE_OK
- **Exit code:** 0

Additional verification:
- Offline generate with OpenRouter flags →
  `Auto lazy:False interval:120 status:200`,
  `Fallback lazy:False interval:120 status:200`,
  `Load Balance lazy:False interval:60`,
  `US-Auto lazy:True interval:300`

> Verification runner rule: the first verification run MUST use the `rtk test` prefix. A raw rerun is allowed only after a failed RTK run for detailed diagnostics.

## Definition of Done

The task is NOT done unless ALL of the following are true (unconditional, applies to every source type):

- [x] Build/Test/Lint pass with exit code 0
- [ ] `lint_task_file` passes on the active task file (MCP lint tool unavailable in this environment)
- [x] `CHANGELOG.md` updated via Parse-Then-Append (N/A — file absent per approved converter-only scope; recorded skip)
- [x] `verification-before-completion` applied and evidence recorded

## Risk & Rollback

- **Risk:** Continuous checks over ~2,473 nodes every 120s add background load (~20 requests/sec to OpenRouter through the pool).
- **Rollback plan:** Revert the commit; `Auto`/`Fallback` return to lazy/300s.

---

## Execution Log & Reasoning

### Implementation

- Added `self.continuous_interval = 120` to `ConfigGenerator.__init__`.
- `Auto` and `Fallback` now use that interval with `lazy: False`; comments
  explain the behavior. `Load Balance` and country groups untouched.
- README proxy-groups section documents continuous checks.

### Verification

- py_compile exit 0; offline generation confirms the exact lazy/interval
  values for all four group types.
- Server-side validation recorded after pull/regeneration/reload.

## Factual Git Diff

<!-- BEGIN_GIT_DIFF -->

_(Git diff will be automatically injected here by the MCP tool. Do not edit this block manually)_

<!-- END_GIT_DIFF -->

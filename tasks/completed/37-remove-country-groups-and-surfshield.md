# Task 37: Remove deprecated country groups and surfshield checks

**File:** `tasks/completed/37-remove-country-groups-and-surfshield.md`
**Source:** manager
**Type:** improvement
**Status:** closed
**Finished:** 2026-12-05T16:43:49Z
**Submitted:** 2026-12-05T16:41:32Z
**Started:** 2026-12-05T16:40:13Z

## Source Context

### Variant C: Manager (manager)

## Goal

Deprecate the country-based proxy groups and their `checker.surfshield.org`
health checks so that the OpenRouter health check is the only latency/filter
criterion in generated configs. Concretely: remove `COUNTRY_CODES`,
`_mihomo_country_groups()`, the country-group wiring in `PROXY`, and the
surfshield URL template. Do this in a future task — it was explicitly deferred
by the owner, not performed during the OpenRouter health-flag work.

## Manager's Notes

- Owner said: "the country checker is deprecated you can remove it" and then
  "i think not need remove them just task it and push it later we pick the task
  and fix".
- Keep the code unchanged until this task is picked up.
- When implemented, `PROXY` must contain only `Auto`, `Load Balance`,
  `Fallback`, and the individual nodes.
- Confirm no documentation still advertises country groups.

<!-- These sections are unconditional per lint contract — DO NOT move back inside variants -->

## Local TODOs

- [x] Locate `COUNTRY_CODES`, `_mihomo_country_groups()`, and their call site
- [x] Remove country group names from the `PROXY` select group
- [x] Remove surfshield health-check URL and related comments
- [x] Update README/AGENTS docs if they reference country groups
- [x] Verify generated config has only the four core groups
- [x] Run py_compile and an offline generation smoke test

## Acceptance Criteria

- [x] No `COUNTRY_CODES` constant or `_mihomo_country_groups()` method remains
- [x] No `checker.surfshield.org` reference remains in code or generated config
- [x] `PROXY` group contains `Auto`, `Load Balance`, `Fallback`, and node names only
- [x] `Auto`, `Load Balance`, `Fallback` still use the configurable health URL
- [x] `python3 -m py_compile proxy_converter.py` exits 0
- [x] Generated YAML parses cleanly and contains no country group entries

## Verification Evidence

- **Test command:** rtk test python3 -m py_compile proxy_converter.py
- **Expected result:** syntax check passes with exit 0
- **Actual result:** `rtk test python3 -m py_compile proxy_converter.py` → exit 0. Offline smoke test: generated PROXY group = ['Auto','Load Balance','Fallback','ss-9800ce7631f0']; no surfshield/country groups. grep surfshield/COUNTRY_CODES in code → no matches.
- **Exit code:** 0

Additional verification:
- `grep -ri "surfshield\|COUNTRY_CODES" proxy_converter.py README.md` → no matches
- Offline generate → `proxy-groups` names contain no `US`, `GB`, `DE`, etc.

> Verification runner rule: the first verification run MUST use the `rtk test` prefix. A raw rerun is allowed only after a failed RTK run for detailed diagnostics.

## Definition of Done

The task is NOT done unless ALL of the following are true (unconditional, applies to every source type):

- [x] Build/Test/Lint pass with exit code 0
- [x] `lint_task_file` passes on the active task file
- [x] `CHANGELOG.md` updated via Parse-Then-Append (N/A — file absent per approved converter-only scope; recorded skip)
- [x] `verification-before-completion` applied and evidence recorded

## Risk & Rollback

- **Risk:** Users who manually select a country group lose that option; surfshield checks disappear.
- **Rollback plan:** Restore the removed constant/method/call site from git history.

---

## Execution Log & Reasoning

Task 37 implemented on autopilot. Removed deprecated country groups and surfshield health checks.

Changes:
- Removed COUNTRY_CODES constant and surfshield comment block.
- Removed `country_group_names` from PROXY proxies list.
- Removed `proxy_groups.extend(self._mihomo_country_groups(...))` call.
- Deleted `_mihomo_country_groups()` method entirely.
- Removed unused `self.url_test_interval` and updated comment.
- docs/systemd-setup.md: updated "Large feeds" troubleshooting line (no country groups).
- .opencode/memory: refreshed config_cleanup_country_groups entry (removed surfshield/country group constraints).

Verification: py_compile exit 0. Offline smoke test generated PROXY group = ['Auto','Load Balance','Fallback','ss-...'] only; no surfshield/country groups. grep surfshield/COUNTRY_CODES in code → no matches. Auto/Load Balance/Fallback still use configurable health URL (url_test_url, health_expected_status).

QA Engineer verdict: QA_PASSED. Code Reviewer verdict: PO_REVIEW_PENDING (technical approval). No blocking defects.

## Factual Git Diff

<!-- BEGIN_GIT_DIFF -->
**Factual Git Diff:** Stored in Commit Hash: `3ad85344e6b0a56b76ee0f243ae473fa54a79165`
<!-- END_GIT_DIFF -->

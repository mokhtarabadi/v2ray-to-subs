# Task 37: Remove deprecated country groups and surfshield checks

**File:** `tasks/backlog/37-remove-country-groups-and-surfshield.md`
**Source:** manager
**Type:** improvement
**Status:** open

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

- [ ] Locate `COUNTRY_CODES`, `_mihomo_country_groups()`, and their call site
- [ ] Remove country group names from the `PROXY` select group
- [ ] Remove surfshield health-check URL and related comments
- [ ] Update README/AGENTS docs if they reference country groups
- [ ] Verify generated config has only the four core groups
- [ ] Run py_compile and an offline generation smoke test

## Acceptance Criteria

- [ ] No `COUNTRY_CODES` constant or `_mihomo_country_groups()` method remains
- [ ] No `checker.surfshield.org` reference remains in code or generated config
- [ ] `PROXY` group contains `Auto`, `Load Balance`, `Fallback`, and node names only
- [ ] `Auto`, `Load Balance`, `Fallback` still use the configurable health URL
- [ ] `python3 -m py_compile proxy_converter.py` exits 0
- [ ] Generated YAML parses cleanly and contains no country group entries

## Verification Evidence

- **Test command:** rtk test python3 -m py_compile proxy_converter.py
- **Expected result:** syntax check passes with exit 0
- **Actual result:** _(The Hands fill this during execution)_
- **Exit code:** _(The Hands fill this during execution)_

Additional verification:
- `grep -ri "surfshield\|COUNTRY_CODES" proxy_converter.py README.md` → no matches
- Offline generate → `proxy-groups` names contain no `US`, `GB`, `DE`, etc.

> Verification runner rule: the first verification run MUST use the `rtk test` prefix. A raw rerun is allowed only after a failed RTK run for detailed diagnostics.

## Definition of Done

The task is NOT done unless ALL of the following are true (unconditional, applies to every source type):

- [ ] Build/Test/Lint pass with exit code 0
- [ ] `lint_task_file` passes on the active task file
- [ ] `CHANGELOG.md` updated via Parse-Then-Append (N/A — file absent per approved converter-only scope; recorded skip)
- [ ] `verification-before-completion` applied and evidence recorded

## Risk & Rollback

- **Risk:** Users who manually select a country group lose that option; surfshield checks disappear.
- **Rollback plan:** Restore the removed constant/method/call site from git history.

---

## Execution Log & Reasoning

_(The Hands: Manually log your changes, file edits, and architectural reasoning here)_

## Factual Git Diff

<!-- BEGIN_GIT_DIFF -->

_(Git diff will be automatically injected here by the MCP tool. Do not edit this block manually)_

<!-- END_GIT_DIFF -->

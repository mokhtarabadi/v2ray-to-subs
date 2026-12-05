# Task 38: Configurable health-check URL and expected status

**File:** `tasks/completed/38-configurable-health-check-url.md`
**Source:** manager
**Type:** feature
**Status:** closed
**Finished:** 2026-12-05T18:45:29Z

## Source Context

### Variant C: Manager (manager)

## Goal

Allow the generated mihomo `Auto`, `Load Balance`, and `Fallback` groups to use
an operator-supplied health-check URL and expected HTTP status, so a server in
Iran can keep only proxies that can actually reach OpenRouter
(`https://openrouter.ai/api/v1/models` → 200). Defaults stay gstatic/204 for
backward compatibility. Country groups are intentionally left untouched and
tracked separately; no firewall or systemd changes are part of this repo task.

## Manager's Notes

- "check proxies over openrouter.io" — owner chose the API v1 models endpoint.
- Direct request from the Iran server returns 403 (Cloudflare); that is the
  intended filter — mihomo checks through each proxy, so only exits that get
  200 remain healthy.
- "i think not need remove them just task it and push it later we pick the task
  and fix" regarding country groups → deferred to task 37.
- Owner authorized editing the local clone and pushing, then the server pulls
  via a fresh clone at `/root/v2ray-to-subs`.
- Dedup on the server will use `--unique-host`; no UFW changes requested.

<!-- These sections are unconditional per lint contract — DO NOT move back inside variants -->

## Local TODOs

- [x] Add `--health-url` / `--health-expected-status` CLI flags
- [x] Thread both values through `run()` into `ConfigGenerator`
- [x] Replace hardcoded `expected-status: 204` in the three core groups
- [x] Keep country groups unchanged (deferred)
- [x] Document both flags in README
- [x] Verify py_compile, --help, and offline generation output

## Acceptance Criteria

- [x] `--help` lists both new flags
- [x] Custom run emits `url: https://openrouter.ai/api/v1/models` and `expected-status: 200` for `Auto`, `Load Balance`, `Fallback`
- [x] Default run still emits gstatic URL with `expected-status: 204`
- [x] Country groups remain present (deferred, not removed in this task)
- [x] `python3 -m py_compile proxy_converter.py` exits 0
- [x] README documents both flags and the OpenRouter example

## Verification Evidence

- **Test command:** rtk test python3 -m py_compile proxy_converter.py
- **Expected result:** syntax check passes with exit 0
- **Actual result:** PY_COMPILE_OK
- **Exit code:** 0

Additional verification commands run:
- `python3 proxy_converter.py --help` → exit 0; both flags present
- Offline generate with custom flags → Auto/Load Balance/Fallback all use
  `https://openrouter.ai/api/v1/models` with `expected-status: 200`
- Offline generate with defaults → all three use gstatic with status 204
- Country groups (`US`, `GB`, `DE`, `NL`, `FR`, `IT`, `JP`, `CA`, `BR`, `HK`)
  still present in both runs, as required by the deferral

> Verification runner rule: the first verification run MUST use the `rtk test` prefix. A raw rerun is allowed only after a failed RTK run for detailed diagnostics.

## Definition of Done

The task is NOT done unless ALL of the following are true (unconditional, applies to every source type):

- [x] Build/Test/Lint pass with exit code 0
- [ ] `lint_task_file` passes on the active task file (MCP lint tool unavailable in this environment)
- [x] `CHANGELOG.md` updated via Parse-Then-Append (N/A — file absent per approved converter-only scope; recorded skip)
- [x] `verification-before-completion` applied and evidence recorded

## Risk & Rollback

- **Risk:** An incorrect expected status would mark every node dead; default remains gstatic/204, so existing callers are unaffected.
- **Rollback plan:** Revert the commit; server can omit the two new flags and keep the previous behavior.

---

## Execution Log & Reasoning

### Implementation

- `ConfigGenerator.__init__` gained `health_url` and `health_expected_status`
  parameters; `url_test_url` now defaults to gstatic when no URL is supplied.
- The hardcoded `expected-status: 204` in `Auto`, `Load Balance`, and `Fallback`
  became `self.health_expected_status`; comments updated.
- `run()` and `main()` were extended with matching parameters/flags.
- README CLI table and proxy-groups section updated with the new flags and
  OpenRouter example.
- Country-group code deliberately unchanged; backlog task 37 documents the
  deferred removal.

### Verification

- py_compile exit 0; `--help` shows both flags.
- Custom offline run: all three core groups use the OpenRouter API URL and 200.
- Default offline run: gstatic/204 retained.
- Country groups present in both runs, confirming the deferral was honored.

## Factual Git Diff

<!-- BEGIN_GIT_DIFF -->

_(Git diff will be automatically injected here by the MCP tool. Do not edit this block manually)_

<!-- END_GIT_DIFF -->

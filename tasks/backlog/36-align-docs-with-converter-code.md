# Task 36: Align README and AGENTS docs with converter-only code

**File:** `tasks/backlog/36-align-docs-with-converter-code.md`
**Source:** manager
**Type:** improvement
**Status:** open

## Source Context

### Variant C: Manager (manager)

## Goal

Reconcile stale repository documentation with the actual converter-only
implementation. An exploration of the repository on 2026-12-05 found that
`README.md`, `AGENTS.md`, `docs/systemd-setup.md`, and the project memory entry
still describe behavior that was removed or changed in earlier completed tasks
(sing-box output, DNS/TUN values, "no systemd" end state, default subscription
URL). The code is the source of truth; documentation must be corrected so
future tasks are not planned against phantom features.

## Manager's Notes

- Repository owner explicitly authorized creating a backlog task from the
  findings and committing/pushing it (or filing a GitHub issue instead).
- This task is documentation-only; do not change `proxy_converter.py` behavior.
- `README.md` Markets the tool as a "SingBox config generator" and documents
  `singbox_config.json`, `--only`, `--singbox-out`, and `sing-box check`, but
  `proxy_converter.py` has zero sing-box code (grep: no matches) and `--help`
  exposes no such flags. Task 31 explicitly dropped sing-box generation.
- `AGENTS.md` states the repository has "no balancer, systemd units, wrapper
  scripts... or OpenCode config" and forbids restoring systemd, yet
  `systemd/user/` and `docs/systemd-setup.md` exist (added by Task 30).
- `AGENTS.md` also claims there is "no `.opencode/` directory", but
  `.opencode/memory/index.md` and a project memory file are tracked.
- `docs/systemd-setup.md` still says the timer regenerates both sing-box and
  mihomo configs and lists `~/.config/mihomo/singbox_config.json`; the current
  `proxy-gen.service` only invokes the converter with `--clash-out`.
- `README.md` documents DNS on `0.0.0.0:1053` with three Cloudflare resolvers
  and TUN `stack: mixed`; the generated config uses `127.0.0.1:1053`, a single
  resolver (`1.1.1.1`), and `stack: mips`.
- `.opencode/memory/project/config_cleanup_country_groups.md` records an older
  default subscription URL (sakha1370/OpenRay) than the code's
  `barry-far/V2ray-config` `All_Configs_Sub.txt`.
- `requirements.txt` lists pytest, black, flake8, colorlog, cryptography,
  requests and urllib3, but the repository has no tests and the converter
  imports only stdlib modules plus `yaml`; document this mismatch or trim
  the dependency list.

## Findings (evidence from 2026-12-05 exploration)

| Location | Documented | Actual |
| --- | --- | --- |
| `README.md:3-5,39,60,80-91` | SingBox generator, `--only`, `--singbox-out`, `sing-box check` | No sing-box code/flags; Clash-only output (Task 31) |
| `README.md:74` | Fake-IP DNS on `0.0.0.0:1053` | `proxy_converter.py:1557` → `127.0.0.1:1053` |
| `README.md:77` | Resolvers `1.1.1.1`, `1.0.0.1`, `cloudflare-dns.com` | `proxy_converter.py:1570-1574` → `1.1.1.1` only |
| `README.md:75` | TUN `stack: mixed` | `proxy_converter.py:1586` → `stack: mips` |
| `AGENTS.md:7-11,48,86` | No systemd units / no `.opencode/` directory | `systemd/user/` + `.opencode/memory/` are tracked |
| `docs/systemd-setup.md:4-6,22` | Timer regenerates both configs incl. sing-box | `proxy-gen.service:15` writes only `clash_config.yaml` |
| `.opencode/memory/project/config_cleanup_country_groups.md:14` | Default feed = sakha1370/OpenRay | `proxy_converter.py:139` = barry-far `All_Configs_Sub.txt` |
| `requirements.txt:1-18` | pytest, black, flake8, colorlog, etc. | No tests; runtime import is `yaml` + stdlib only |

Verification commands already run during discovery (no code changes):
`python3 proxy_converter.py --help` (9 flags, no sing-box flags),
`python3 -m py_compile proxy_converter.py` (exit 0), `grep -i singbox
proxy_converter.py` (no matches), and an offline parse/generate smoke test that
emitted a Clash config with `tun.enable=false`, DNS `127.0.0.1:1053`, and
`stack: mips`.

<!-- These sections are unconditional per lint contract — DO NOT move back inside variants -->

## Local TODOs

- [ ] Re-read `AGENTS.md` and `docs/conventions.md` (FIRST-READ RULE) before editing
- [ ] Rewrite README to describe Clash-only generation and remove sing-box claims/flags
- [ ] Correct README DNS bind address, resolver list, and TUN stack to match generated config
- [ ] Update `AGENTS.md` to acknowledge tracked systemd units and `.opencode/memory/` (or scope the rules explicitly)
- [ ] Update `docs/systemd-setup.md` to remove sing-box generation/output claims
- [ ] Refresh or annotate the stale default-URL memory entry
- [ ] Clarify `requirements.txt` runtime vs optional/dev dependencies
- [ ] Re-run verification commands and confirm no stale claims remain

## Acceptance Criteria

- [ ] `README.md` contains no sing-box config/flag/check claims and matches `proxy_converter.py --help`
- [ ] README DNS/TUN values match generated output (`127.0.0.1:1053`, `1.1.1.1`, `stack: mips`)
- [ ] `AGENTS.md` no longer denies the existence of tracked `systemd/` and `.opencode/` files
- [ ] `docs/systemd-setup.md` describes only the Clash config generated by `proxy-gen.service`
- [ ] Project memory no longer advertises an obsolete default subscription URL
- [ ] `requirements.txt` distinguishes runtime from optional/test tooling, or is trimmed
- [ ] `python3 -m py_compile proxy_converter.py` exits 0 and `python3 proxy_converter.py --help` exits 0
- [ ] No functional change to `proxy_converter.py` (`git diff --stat proxy_converter.py` empty)

## Verification Evidence

- **Test command:** rtk test python3 -m py_compile proxy_converter.py
- **Expected result:** syntax check passes with exit 0
- **Actual result:** _(The Hands fill this during execution)_
- **Exit code:** _(The Hands fill this during execution)_

Additional verification to record:
- `python3 proxy_converter.py --help` → exit 0, flags match README table
- `grep -rin "singbox\|sing-box\|--only" README.md docs/ AGENTS.md` → only intentional historical/removal statements
- Generated config smoke test → DNS `127.0.0.1:1053`, `stack: mips`, resolver `1.1.1.1`

> Verification runner rule: the first verification run MUST use the `rtk test` prefix. A raw rerun is allowed only after a failed RTK run for detailed diagnostics.

## Definition of Done

The task is NOT done unless ALL of the following are true (unconditional, applies to every source type):

- [ ] Build/Test/Lint pass with exit code 0
- [ ] `lint_task_file` passes on the active task file
- [ ] `CHANGELOG.md` updated via Parse-Then-Append (N/A — file absent per approved converter-only scope; recorded skip)
- [ ] `verification-before-completion` applied and evidence recorded

> **Box-checking mandate:** During the implementation `<summary_phase>`, the Hands MUST check every `## Acceptance Criteria` and `## Definition of Done` box that is genuinely satisfied by the recorded `## Verification Evidence` — do NOT defer box-checking to a closure task.

## Risk & Rollback

- **Risk:** Documentation edits could accidentally reintroduce references to removed features or misstate behavior; no runtime risk because code is untouched.
- **Rollback plan:** Revert the documentation commit (`git revert <sha>`); generated config behavior is unchanged.

---

## Execution Log & Reasoning

_(The Hands: Manually log your changes, file edits, and architectural reasoning here)_

## Factual Git Diff

<!-- BEGIN_GIT_DIFF -->

_(Git diff will be automatically injected here by the MCP tool. Do not edit this block manually)_

<!-- END_GIT_DIFF -->

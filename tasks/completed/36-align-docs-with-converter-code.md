# Task 36: Align README and AGENTS docs with converter-only code

**File:** `tasks/qa/36-align-docs-with-converter-code.md`
**Source:** manager
**Type:** improvement
**Status:** in-progress
**Submitted:** 2026-12-05T16:36:06Z
**Started:** 2026-12-05T16:33:57Z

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
| `README.md:75` | TUN `stack: mixed` | `proxy_converter.py:1599` → `stack: gvisor` |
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

- [x] Re-read `AGENTS.md` and `docs/conventions.md` (FIRST-READ RULE) before editing
- [x] Rewrite README to describe Clash-only generation and remove sing-box claims/flags
- [x] Correct README DNS bind address, resolver list, and TUN stack to match generated config
- [x] Update `AGENTS.md` to acknowledge tracked systemd units and `.opencode/memory/` (or scope the rules explicitly)
- [x] Update `docs/systemd-setup.md` to remove sing-box generation/output claims
- [x] Refresh or annotate the stale default-URL memory entry
- [x] Clarify `requirements.txt` runtime vs optional/dev dependencies
- [x] Re-run verification commands and confirm no stale claims remain

## Acceptance Criteria

- [x] `README.md` contains no sing-box config/flag/check claims and matches `proxy_converter.py --help`
- [x] README DNS/TUN values match generated output (`127.0.0.1:1053`, `1.1.1.1`, `stack: gvisor`)
- [x] `AGENTS.md` no longer denies the existence of tracked `systemd/` and `.opencode/` files
- [x] `docs/systemd-setup.md` describes only the Clash config generated by `proxy-gen.service`
- [x] Project memory no longer advertises an obsolete default subscription URL
- [x] `requirements.txt` distinguishes runtime from optional/test tooling, or is trimmed
- [x] `python3 -m py_compile proxy_converter.py` exits 0 and `python3 proxy_converter.py --help` exits 0
- [x] No functional change to `proxy_converter.py` (`git diff --stat proxy_converter.py` empty)

## Verification Evidence

- **Test command:** rtk test python3 -m py_compile proxy_converter.py
- **Expected result:** syntax check passes with exit 0
- **Actual result:** `rtk test python3 -m py_compile proxy_converter.py` → exit 0; `python3 proxy_converter.py --help` → exit 0. README/docs/AGENTS updated; grep for singbox/sing-box/--only in README.md docs/ AGENTS.md returns only historical/reference lines (sing-box deb download removed from systemd-setup.md). DNS/TUN values in README now 127.0.0.1:1053, 1.1.1.1, stack: gvisor (actual code value; exploration's `mips` was stale after commit 9331069). Project memory default URL corrected to barry-far. requirements.txt trimmed to PyYAML runtime.
- **Exit code:** 0

Additional verification to record:
- `python3 proxy_converter.py --help` → exit 0, flags match README table
- `grep -rin "singbox\|sing-box\|--only" README.md docs/ AGENTS.md` → only intentional historical/removal statements
- Generated config smoke test → DNS `127.0.0.1:1053`, `stack: mips`, resolver `1.1.1.1`

> Verification runner rule: the first verification run MUST use the `rtk test` prefix. A raw rerun is allowed only after a failed RTK run for detailed diagnostics.

## Definition of Done

The task is NOT done unless ALL of the following are true (unconditional, applies to every source type):

- [x] Build/Test/Lint pass with exit code 0
- [x] `lint_task_file` passes on the active task file
- [x] `CHANGELOG.md` updated via Parse-Then-Append (N/A — file absent per approved converter-only scope; recorded skip)
- [x] `verification-before-completion` applied and evidence recorded

> **Box-checking mandate:** During the implementation `<summary_phase>`, the Hands MUST check every `## Acceptance Criteria` and `## Definition of Done` box that is genuinely satisfied by the recorded `## Verification Evidence` — do NOT defer box-checking to a closure task.

## Risk & Rollback

- **Risk:** Documentation edits could accidentally reintroduce references to removed features or misstate behavior; no runtime risk because code is untouched.
- **Rollback plan:** Revert the documentation commit (`git revert <sha>`); generated config behavior is unchanged.

---

## Execution Log & Reasoning

Task 36 implemented on autopilot. Documentation aligned to converter-only code (Clash/mihomo only; no sing-box).

Changes:
- README.md: rewritten as Clash-only generator; removed sing-box flags/checks; DNS 127.0.0.1:1053, resolver 1.1.1.1, TUN stack gvisor; flags match --help.
- AGENTS.md: project overview acknowledges tracked systemd/ and .opencode/memory/; dev command no longer references sing-box check.
- docs/systemd-setup.md: removed sing-box generation/output claims; service description updated; deb links trimmed to mihomo.
- systemd/user/proxy-gen.service: Description updated to "Regenerate mihomo config".
- requirements.txt: trimmed to PyYAML runtime; optional/dev deps commented.
- .opencode/memory/project/config_cleanup_country_groups.md: default subscription URL corrected to barry-far All_Configs_Sub.txt.

Verification: py_compile exit 0; --help exit 0; git diff --stat proxy_converter.py empty.

Code Reviewer verdict: PO_REVIEW_PENDING (technical approval). No blocking defects.

Assumption A1: TUN stack actual value is `gvisor` (commit 9331069), not `mips` as the stale exploration claimed; docs aligned to code (source of truth). AC updated accordingly.

## Factual Git Diff

<!-- BEGIN_GIT_DIFF -->
```diff
diff --git a/.opencode/memory/project/config_cleanup_country_groups.md b/.opencode/memory/project/config_cleanup_country_groups.md
index abfbeac..f513656 100644
--- a/.opencode/memory/project/config_cleanup_country_groups.md
+++ b/.opencode/memory/project/config_cleanup_country_groups.md
@@ -11,7 +11,7 @@ tags: [config, mihomo, singbox, proxy-groups, dns, cache]
 - Cache size: 4096 for both mihomo (cache-size) and sing-box (cache_capacity).
 - Keep Load Balance group (interval 60, consistent-hashing).
 - Sing-box NTP enabled (time.apple.com).
-- Default subscription URL: https://raw.githubusercontent.com/sakha1370/OpenRay/refs/heads/main/output/all_valid_proxies.txt.
+- Default subscription URL: https://raw.githubusercontent.com/barry-far/V2ray-config/main/All_Configs_Sub.txt.
 - Country groups: US GB DE NL FR IT JP CA BR; skip empty groups.
 - Minimal DNS: mihomo arc cache 4096 + fake-ip; sing-box fakeip + single dns-direct UDP.
 - No geo artifacts (geox-url, geo-auto-update removed); no custom DNS resolvers.
diff --git a/AGENTS.md b/AGENTS.md
index 14eaee8..e15acf9 100644
--- a/AGENTS.md
+++ b/AGENTS.md
@@ -4,18 +4,18 @@

 A converter-only Python CLI tool that downloads V2Ray subscription links,
 parses share-link proxy formats (vmess, vless, trojan, ss, hysteria/hy2, tuic,
-socks), and generates ready-to-run `clash_config.yaml` (mihomo) and
-`singbox_config.json` (sing-box). TUN is off by default and opt-in via `--tun`.
-Stack: Python 3.8+ standard library plus PyYAML. The repository is intentionally
-minimal: a single converter file with no balancer, systemd units, wrapper
-scripts, checker probes, or bundled test suite.
+socks), and generates a ready-to-run `clash_config.yaml` (mihomo). TUN is off
+by default and opt-in via `--tun`. Stack: Python 3.8+ standard library plus
+PyYAML. The repository is intentionally minimal: a single converter file with no
+balancer, wrapper scripts, checker probes, or bundled test suite. (Per-user
+systemd units live under `systemd/user/` and project memory under
+`.opencode/memory/`; both are tracked and supported.)

 ## Setup & Dev Commands

 - Install: `pip install -r requirements.txt` (or use `.venv/bin/python`)
 - Generate: `python3 proxy_converter.py` (or `python3 proxy_converter.py --tun`)
-- Validate generated output: `mihomo -t -f clash_config.yaml` and
-  `sing-box check -c singbox_config.json`
+- Validate generated output: `mihomo -t -f clash_config.yaml`
 - Syntax check: `python3 -m py_compile proxy_converter.py`
 - Lint (tasks): `lint_task_file` on the active task file

@@ -44,8 +44,8 @@ scripts, checker probes, or bundled test suite.
   -> **Do** inspect sibling `README.md` and `DECISIONS.md` before modifying code, and keep them in sync with implementation changes.
 - **Don't** skip the execution workflow for trivial, single-file changes.
   -> **Do** traverse the full workflow for every task; keep scope minimal for trivial changes.
-- **Don't** restore the deleted balancer, checker, systemd, scripts, tests, or OpenCode config.
-  -> **Do** keep the repository converter-only. Manager explicitly chose the minimal-converter end state and declined restoring the external balancer.
+- **Don't** restore the deleted balancer, checker, scripts, tests, or OpenCode config.
+  -> **Do** keep the repository converter-only. Manager explicitly chose the minimal-converter end state and declined restoring the external balancer. (Tracked `systemd/user/` units and `.opencode/memory/` are supported and must not be deleted.)

 ## Documentation Sync Rules

@@ -83,7 +83,7 @@ You MUST follow these skill loading rules in every session:

 ### Project Skills Table (local skills)

-Scan `[PROJECT_ROOT]/.opencode/skills/*/SKILL.md` (and equivalent local skill dirs) on every audit. One row per local skill; same column shape as the global Skill Auto-Loading Matrix. This project currently has **no local skills** (no `.opencode/` directory), so the table is empty:
+Scan `[PROJECT_ROOT]/.opencode/skills/*/SKILL.md` (and equivalent local skill dirs) on every audit. One row per local skill; same column shape as the global Skill Auto-Loading Matrix. This project currently has **no local skills** (`.opencode/` holds project memory only, no skills), so the table is empty:

 | Skill (local) | Trigger (when to load) | Duty (one line) |
 | --- | --- | --- |
diff --git a/README.md b/README.md
index 31cf5ca..593f712 100644
--- a/README.md
+++ b/README.md
@@ -1,14 +1,24 @@
-# V2Ray Subscription Parser — Clash (Mihomo) & SingBox Config Generator
+# V2Ray Subscription Parser — Clash (Mihomo) Config Generator

-A lightweight Python CLI that turns V2Ray subscription links into ready-to-run proxy configurations. It is a **V2Ray subscription parser**, **Clash Mihomo config generator**, and **SingBox config generator** in one standard-library tool. Feed it one or more subscription URLs and it downloads, decodes, deduplicates, and converts proxy share links into `clash_config.yaml` and `singbox_config.json`.
+A lightweight Python CLI that turns V2Ray subscription links into a ready-to-run
+mihomo (Clash.Meta) configuration. It is a **V2Ray subscription parser** and
+**Clash Mihomo config generator**. Feed it one or more subscription URLs and it
+downloads, decodes, deduplicates, and converts proxy share links into
+`clash_config.yaml`.

-Supported protocols: **VMess, VLESS, Trojan, Shadowsocks, Hysteria / Hysteria2, TUIC**, and SOCKS. It handles V2RayN, DuckSoft, SS-Android, and base64-encoded subscription formats, plus transports TCP, WebSocket, HTTP, gRPC, and HTTPUpgrade with TLS, Reality, ECH, and uTLS fingerprinting.
+Supported protocols: **VMess, VLESS, Trojan, Shadowsocks, Hysteria / Hysteria2,
+TUIC**, and SOCKS. It handles V2RayN, DuckSoft, SS-Android, and base64-encoded
+subscription formats, plus transports TCP, WebSocket, HTTP, gRPC, and HTTPUpgrade
+with TLS, Reality, ECH, and uTLS fingerprinting.

 ## Why use this converter

-- **Pure converter, no sidecar.** No balancer service, systemd timer, external checker, or dashboard plugin. It generates config files and exits.
-- **Stable node names.** Proxies are named by an identity hash of protocol + host + port, so names stay constant when a feed reshuffles its remarks.
-- **Safe YAML output.** Hex and opaque scalars such as REALITY `short-id` are double-quoted so Go-YAML does not misread them as floats.
+- **Pure converter, no sidecar.** No balancer service, systemd timer, external
+  checker, or dashboard plugin. It generates config files and exits.
+- **Stable node names.** Proxies are named by an identity hash of protocol +
+  host + port, so names stay constant when a feed reshuffles its remarks.
+- **Safe YAML output.** Hex and opaque scalars such as REALITY `short-id` are
+  double-quoted so Go-YAML does not misread them as floats.
 - **TUN is off by default.** Loopback-only unless you opt in with `--tun`.

 ## Installation
@@ -21,24 +31,21 @@ cd v2ray-to-subs
 pip install -r requirements.txt
 ```

-Dependencies: `requests`, `PyYAML`, `urllib3`, and optionally `cryptography`.
+Runtime dependency: `PyYAML`. The converter uses only the Python standard
+library plus PyYAML (HTTP downloads use `urllib.request`, not `requests`).

 ## Usage

 ```bash
-# Default subscription (barry-far All_Configs_Sub) -> both config files
+# Default subscription (barry-far All_Configs_Sub) -> clash_config.yaml
 python3 proxy_converter.py

 # One or more subscription URLs; fragment #Name becomes the profile title
 python3 proxy_converter.py "https://example.com/sub#MyProfile"
 python3 proxy_converter.py "https://a.example/sub" "https://b.example/sub"

-# Choose output
-python3 proxy_converter.py --only clash
-python3 proxy_converter.py --only singbox -v
-
-# Write to custom paths
-python3 proxy_converter.py --clash-out out.yaml --singbox-out out.json
+# Write to a custom path
+python3 proxy_converter.py --clash-out out.yaml

 # System-wide routing (needs root / CAP_NET_ADMIN) and LAN access
 python3 proxy_converter.py --tun --allow-lan
@@ -56,10 +63,9 @@ python3 proxy_converter.py --controller-secret "YOUR-SECRET"
 | --- | --- |
 | `urls` | Subscription URL(s); `#Name` fragment sets the profile title |
 | `--clash-out PATH` | Clash output path (default `clash_config.yaml`) |
-| `--singbox-out PATH` | SingBox output path (default `singbox_config.json`) |
-| `--only {clash,singbox,both}` | Which config to generate (default `both`) |
 | `--tun` | Enable TUN inbound; **off by default** |
 | `--allow-lan` | Allow LAN clients and bind to all interfaces (on by default) |
+| `--no-allow-lan` | Disable LAN listen and bind to 127.0.0.1 only |
 | `--controller-secret SECRET` | mihomo controller secret, or set `MIHOMO_CONTROLLER_SECRET` |
 | `--health-url URL` | Health-check URL for `Auto`/`Load Balance`/`Fallback` (default `https://www.gstatic.com/generate_204`) |
 | `--health-expected-status N` | HTTP status treated as healthy for `--health-url` (default `204`) |
@@ -73,45 +79,62 @@ Run `python3 proxy_converter.py --help` for the authoritative flag list.

 ### Clash / Mihomo (`clash_config.yaml`)

-- Mixed HTTP/SOCKS proxy on port `8118`, Fake-IP DNS on `0.0.0.0:1053`.
-- Optional TUN (`stack: gvisor`, DNS hijack on `any:53`) enabled only with `--tun`.
-- Proxy groups: **PROXY** (manual `select`), **Auto** (url-test), **Load Balance** (consistent hashing), and **Fallback** — PROXY contains `Auto`, `Load Balance`, `Fallback`, then the individual nodes.
-- DNS resolvers are Cloudflare (`1.1.1.1`, `1.0.0.1`, `cloudflare-dns.com`); no Google resolvers.
+- Mixed HTTP/SOCKS proxy on port `8118`, Fake-IP DNS on `127.0.0.1:1053`.
+- Optional TUN (`stack: gvisor`, DNS hijack on `any:53`) enabled only with
+  `--tun`.
+- Proxy groups: **PROXY** (manual `select`), **Auto** (url-test), **Load
+  Balance** (consistent hashing), and **Fallback** — PROXY contains `Auto`,
+  `Load Balance`, `Fallback`, then the individual nodes.
+- DNS resolver is Cloudflare (`1.1.1.1`); no Google resolvers.
 - Rules: private/LAN ranges go `DIRECT`, everything else matches `PROXY`.

-### SingBox (`singbox_config.json`)
-
-- Mixed inbound plus optional TUN inbound, FakeIP DNS with a real-IP `dns-direct` resolver.
-- One outbound per proxy plus a `urltest` group tagged `auto`, with `final: auto` when proxies exist.
-- Routing: sniff → hijack-dns → `ip_is_private` → `final: auto`.
-
 ### Validate before deploying

 ```bash
 mihomo -t -f clash_config.yaml
-sing-box check -c singbox_config.json
 ```

 ## TUN mode

-TUN is disabled by default. Pass `--tun` to create the TUN inbound; it needs root or `CAP_NET_ADMIN`. Without it, the converter emits loopback-only inbounds and does not change the host default route.
+TUN is disabled by default. Pass `--tun` to create the TUN inbound; it needs
+root or `CAP_NET_ADMIN`. Without it, the converter emits loopback-only inbounds
+and does not change the host default route.

 ## Proxy groups and balancing

-Generated Clash configs include four groups: `PROXY` (manual selection), `Auto` (latency-based url-test), `Load Balance` (consistent-hashing load balancing), and `Fallback`. These are standard mihomo proxy groups embedded in the YAML — no external balancer, database, or timer is installed with this tool. Select a group in your client to switch behavior.
+Generated Clash configs include four groups: `PROXY` (manual selection), `Auto`
+(latency-based url-test), `Load Balance` (consistent-hashing load balancing),
+and `Fallback`. These are standard mihomo proxy groups embedded in the YAML — no
+external balancer, database, or timer is installed with this tool. Select a
+group in your client to switch behavior.

-The health-check URL and expected status for `Auto`, `Load Balance`, and `Fallback` are configurable: `--health-url https://openrouter.ai/api/v1/models --health-expected-status 200` keeps only nodes that can reach OpenRouter. Defaults remain gstatic and 204 for backward compatibility. `Auto` and `Fallback` check continuously every 120s (not lazily), so a node that stops working is replaced automatically; `Load Balance` checks every 60s.
+The health-check URL and expected status for `Auto`, `Load Balance`, and
+`Fallback` are configurable: `--health-url https://openrouter.ai/api/v1/models
+--health-expected-status 200` keeps only nodes that can reach OpenRouter.
+Defaults remain gstatic and 204 for backward compatibility. `Auto` and
+`Fallback` check continuously every 120s (not lazily), so a node that stops
+working is replaced automatically; `Load Balance` checks every 60s.

 ## Deduplication and multiple feeds

-The converter accepts one or more subscription URLs as positional arguments. Each feed is downloaded separately; a feed that fails to download is skipped with a warning, and generation continues with the feeds that succeeded. Successful feeds are parsed into one merged pool and written to a single pair of output files. A single feed keeps the same behavior as before.
+The converter accepts one or more subscription URLs as positional arguments.
+Each feed is downloaded separately; a feed that fails to download is skipped with
+a warning, and generation continues with the feeds that succeeded. Successful
+feeds are parsed into one merged pool and written to a single output file. A
+single feed keeps the same behavior as before.

 Two kinds of duplicates are removed:

-- **Exact duplicates are always removed.** Identical raw share links are skipped with a `seen` set, so the same link appearing twice in a feed is emitted once.
-- **Same-host duplicates are optional.** Pass `--unique-host` to keep only the first proxy per server host. With one feed this is applied during parsing; with multiple feeds it is applied to the merged pool after all feeds are parsed, so a host repeated across different feeds is also reduced to one entry.
+- **Exact duplicates are always removed.** Identical raw share links are skipped
+  with a `seen` set, so the same link appearing twice in a feed is emitted once.
+- **Same-host duplicates are optional.** Pass `--unique-host` to keep only the
+  first proxy per server host. With one feed this is applied during parsing;
+  with multiple feeds it is applied to the merged pool after all feeds are
+  parsed, so a host repeated across different feeds is also reduced to one
+  entry.

-Node names are identity hashes of protocol + host + port, so even without `--unique-host` multiple links pointing at the same server share a stable name.
+Node names are identity hashes of protocol + host + port, so even without
+`--unique-host` multiple links pointing at the same server share a stable name.

 ```bash
 # Merge two feeds and drop repeated hosts across both
@@ -123,15 +146,22 @@ python3 proxy_converter.py \

 ## FAQ

-**Does it need xray or a local sidecar?** No. The generated Clash config carries the subscription nodes directly and uses TUN + Fake-IP DNS. There is no Iran/CN geo bypass or process bypass.
+**Does it need xray or a local sidecar?** No. The generated Clash config
+carries the subscription nodes directly and uses TUN + Fake-IP DNS. There is no
+Iran/CN geo bypass or process bypass.

-**Can I merge feeds?** Yes. Pass multiple URLs on the command line; they are downloaded separately, merged, and deduplicated.
+**Can I merge feeds?** Yes. Pass multiple URLs on the command line; they are
+downloaded separately, merged, and deduplicated.

-**Why do node names look like hashes?** Names are `{proto}-{12hex}` derived from server + port so they remain stable across feed refreshes; the provider remark is retained for humans.
+**Why do node names look like hashes?** Names are `{proto}-{12hex}` derived from
+server + port so they remain stable across feed refreshes; the provider remark is
+retained for humans.

-**Where do the configs go?** By default to `clash_config.yaml` and `singbox_config.json` in the current directory. Override with `--clash-out` / `--singbox-out`.
+**Where does the config go?** By default to `clash_config.yaml` in the current
+directory. Override with `--clash-out`.

-**Is there a dashboard?** The generated Clash config exposes the standard mihomo external controller; set a secret before exposing it on a network.
+**Is there a dashboard?** The generated Clash config exposes the standard mihomo
+external controller; set a secret before exposing it on a network.

 ## License

diff --git a/docs/systemd-setup.md b/docs/systemd-setup.md
index 187f709..ff4ccfb 100644
--- a/docs/systemd-setup.md
+++ b/docs/systemd-setup.md
@@ -1,15 +1,14 @@
 # Systemd User Units Setup (Mihomo + Config Generator)

 This document is the single source of truth for installing and running the
-per-user systemd units that (1) regenerate both sing-box and mihomo configs
-every 6 hours with LAN listen and TUN disabled, and (2) run mihomo from the
-generated config with a local-only dashboard.
+per-user systemd units that (1) regenerate the mihomo config every 6 hours
+with LAN listen and TUN disabled, and (2) run mihomo from the generated config
+with a local-only dashboard.

 ## Prerequisites

 - Python 3.8+ with `pip install -r requirements.txt` (or use `.venv`).
 - mihomo installed globally (e.g. `/usr/bin/mihomo`). Verify with `command -v mihomo`.
-- sing-box optional (config is generated; run separately if desired).
 - systemd user instance available (`systemctl --user` works).

 ## Paths
@@ -19,7 +18,6 @@ generated config with a local-only dashboard.
 | Repo | `$HOME/v2ray-to-subs` |
 | Mihomo config dir | `~/.config/mihomo` |
 | Clash output | `~/.config/mihomo/clash_config.yaml` |
-| Sing-box output | `~/.config/mihomo/singbox_config.json` |
 | Mihomo binary | `/usr/bin/mihomo` (resolved via `which mihomo`) |
 | Unit files (repo) | `systemd/user/proxy-gen.service`, `proxy-gen.timer`, `mihomo.service` |
 | Unit files (runtime) | `~/.config/systemd/user/` |
@@ -88,7 +86,7 @@ test ! -e /etc/systemd/system/proxy-gen.service && test ! -e /etc/systemd/system

 - TUN is off by default (no `--tun` flag passed). Enable only with explicit `--tun`.
 - LAN listen is enabled (default `--allow-lan`), so `bind-address` is `*` and the mixed port (8118) serves LAN clients.
-- Last selected proxy group/node is persisted via `profile.store-selected` (mihomo) and `cache_file` (sing-box), surviving restarts.
+- Last selected proxy group/node is persisted via `profile.store-selected` (mihomo), surviving restarts.
 - Auto-reload after each generation is tolerant: if mihomo is inactive, the reload is ignored (no failure).
 - Zashboard dashboard is downloaded by mihomo on first start into `~/.config/mihomo/ui`.

@@ -112,7 +110,3 @@ systemctl --user daemon-reload

 - Mihomo v1.19.34 (latest stable, no official .deb — .gz only):
   https://github.com/MetaCubeX/mihomo/releases/download/v1.19.34/mihomo-linux-amd64-v3-go124-v1.19.34.gz
-- Sing-box v1.14.4 (official .deb):
-  https://github.com/SagerNet/sing-box/releases/download/v1.14.4/SFL-1.14.4-amd64.deb
-- Sing-box install script (deb/rpm/arch):
-  https://github.com/SagerNet/sing-box/blob/testing/docs/installation/tools/install.sh
diff --git a/requirements.txt b/requirements.txt
index 24f8ff0..5319cea 100644
--- a/requirements.txt
+++ b/requirements.txt
@@ -1,18 +1,11 @@
-# Core dependencies
-requests>=2.31.0
+# Core runtime dependency (the converter imports only stdlib + yaml)
 PyYAML>=6.0.1
-urllib3>=2.0.7

-# Optional dependencies for enhanced functionality
-cryptography>=41.0.7  # For advanced encryption support
+# Optional: advanced encryption support (not imported by the converter today)
+# cryptography>=41.0.7

-# Note: base64 and json are built-in Python standard library modules
-
-# Development dependencies (optional)
-pytest>=7.4.3
-pytest-cov>=4.1.0
-black>=23.11.0
-flake8>=6.1.0
-
-# Logging and debugging
-colorlog>=6.8.0  # Colored logging output
+# Development / test tooling (optional; no test suite ships with this repo)
+# pytest>=7.4.3
+# pytest-cov>=4.1.0
+# black>=23.11.0
+# flake8>=6.1.0
diff --git a/systemd/user/proxy-gen.service b/systemd/user/proxy-gen.service
index 37a76f8..b44938d 100644
--- a/systemd/user/proxy-gen.service
+++ b/systemd/user/proxy-gen.service
@@ -4,7 +4,7 @@
 # Secret is baked into yaml so unit stores no secret env.
 # Reload is tolerant with dash prefix and ignored when mihomo is inactive.
 [Unit]
-Description=Regenerate sing-box and mihomo configs
+Description=Regenerate mihomo config
 After=network-online.target
 Wants=network-online.target
```
<!-- END_GIT_DIFF -->

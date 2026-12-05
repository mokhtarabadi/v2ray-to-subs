# Task 37: Remove deprecated country groups and surfshield checks

**File:** `tasks/qa/37-remove-country-groups-and-surfshield.md`
**Source:** manager
**Type:** improvement
**Status:** in-progress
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
```diff
diff --git a/.opencode/memory/project/config_cleanup_country_groups.md b/.opencode/memory/project/config_cleanup_country_groups.md
index f513656..3cbc3f8 100644
--- a/.opencode/memory/project/config_cleanup_country_groups.md
+++ b/.opencode/memory/project/config_cleanup_country_groups.md
@@ -1,17 +1,15 @@
 ---
-tags: [config, mihomo, singbox, proxy-groups, dns, cache]
+tags: [config, mihomo, proxy-groups, dns, cache]
 ---

-# Task 27 locked constraints for proxy_converter.py
+# Task 27 locked constraints for proxy_converter.py (updated by tasks 36/37)

 - Final MATCH route stays PROXY (not DIRECT).
-- Checker URL template: https://checker.surfshield.org/{CC}, HTTP 200 = pass.
-- Probe all nodes per country; failed nodes stay in global Auto/PROXY.
 - Dashboard UI: Zashboard (external-ui-url zip).
-- Cache size: 4096 for both mihomo (cache-size) and sing-box (cache_capacity).
+- Cache size: 4096 for mihomo (cache-size).
 - Keep Load Balance group (interval 60, consistent-hashing).
-- Sing-box NTP enabled (time.apple.com).
-- Default subscription URL: https://raw.githubusercontent.com/barry-far/V2ray-config/main/All_Configs_Sub.txt.
-- Country groups: US GB DE NL FR IT JP CA BR; skip empty groups.
-- Minimal DNS: mihomo arc cache 4096 + fake-ip; sing-box fakeip + single dns-direct UDP.
+- Minimal DNS: mihomo arc cache 4096 + fake-ip.
 - No geo artifacts (geox-url, geo-auto-update removed); no custom DNS resolvers.
+- Default subscription URL: https://raw.githubusercontent.com/barry-far/V2ray-config/main/All_Configs_Sub.txt.
+- Country-based proxy groups and checker.surfshield.org health checks removed (task 37): PROXY contains only Auto, Load Balance, Fallback, and individual nodes.
+- Sing-box generation removed (task 31): Clash/mihomo only.
diff --git a/docs/systemd-setup.md b/docs/systemd-setup.md
index ff4ccfb..df95e91 100644
--- a/docs/systemd-setup.md
+++ b/docs/systemd-setup.md
@@ -95,7 +95,7 @@ test ! -e /etc/systemd/system/proxy-gen.service && test ! -e /etc/systemd/system
 - **Timer stops after logout:** enable lingering with `loginctl enable-linger $USER`.
 - **Binary path drift:** re-run `command -v mihomo` and update `ExecStart` in `mihomo.service`, then `daemon-reload`.
 - **Secret visibility:** the secret appears in the generation command line briefly; acceptable for local dev scope.
-- **Large feeds:** 9 country groups x N nodes expands config size; monitor client memory.
+- **Large feeds:** many nodes expand config size; monitor client memory.

 ## Rollback

diff --git a/proxy_converter.py b/proxy_converter.py
index 2c94dea..214a750 100644
--- a/proxy_converter.py
+++ b/proxy_converter.py
@@ -185,13 +185,6 @@ REALIP_SUFFIXES = [
     "detectportal.firefox.com",
     "connectivitycheck.gstatic.com",
 ]
-# Top exit countries used for country-based proxy groups.
-# Expanded to top countries per operator choice.
-COUNTRY_CODES = ["US", "GB", "DE", "NL", "FR", "IT", "JP", "CA", "BR", "HK"]
-
-# Country health-check uses checker.surfshield.org which returns 200 for
-# matching country exit IP and 403 otherwise. expected-status filters nodes.
-
 MIHOMO_CACHE_SIZE = 4096


@@ -1092,10 +1085,6 @@ class ConfigGenerator:
         # (200) to keep only nodes that can actually reach that service.
         self.url_test_url = health_url or "https://www.gstatic.com/generate_204"
         self.health_expected_status = int(health_expected_status)
-        self.url_test_interval = 300
-        # Auto/Fallback check continuously so a dead node is replaced
-        # without waiting for the group to be used. Country groups keep
-        # the legacy lazy 300s cadence (deferred removal).
         self.continuous_interval = 120
         self.url_test_tolerance = 50
         self.subscription_title: Optional[str] = None
@@ -1444,14 +1433,12 @@ class ConfigGenerator:
         proxy_groups: List[Dict[str, Any]] = []
         if proxy_names:
             auto_members = list(proxy_names)
-            country_group_names = [cc for cc in COUNTRY_CODES]
             proxy_groups.extend(
                 [
                     {
                         "name": "PROXY",
                         "type": "select",
                         "proxies": ["Auto", "Load Balance", "Fallback"]
-                        + country_group_names
                         + proxy_names,
                         "default-selected": "Auto",
                     },
@@ -1504,10 +1491,6 @@ class ConfigGenerator:
                 {"name": "PROXY", "type": "select", "proxies": ["DIRECT"]}
             )

-        # Country-based exit groups (runtime health via checker URL).
-        if proxy_names:
-            proxy_groups.extend(self._mihomo_country_groups(proxy_names))
-
         rules = self._clash_rules()

         # Per-proxy mixed listeners: one mixed inbound per proxy on a distinct
@@ -1664,60 +1647,6 @@ class ConfigGenerator:
         rules.append("MATCH,PROXY")
         return rules

-    def _mihomo_country_groups(self, proxy_names: List[str]) -> List[Dict[str, Any]]:
-        """Build per-country proxy groups for mihomo.
-
-        Each country gets a select group plus url-test and fallback
-        variants. The health-check URL is templated per country via
-        checker.surfshield.org (returns 200 for
-        matching country exit IP, 403 otherwise). expected-status filters
-        nodes. Runtime health decides membership.
-        """
-        groups: List[Dict[str, Any]] = []
-        if not proxy_names:
-            return groups
-        for cc in COUNTRY_CODES:
-            url = f"https://checker.surfshield.org/{cc}"
-            # Collision guard: a proxy literally named like a group tag
-            # must not shadow the group itself.
-            reserved = {cc, f"{cc}-Auto", f"{cc}-Fallback", f"{cc}-auto"}
-            members = [n for n in proxy_names if n not in reserved]
-            if not members:
-                continue
-            groups.append(
-                {
-                    "name": cc,
-                    "type": "select",
-                    "proxies": [f"{cc}-Auto", f"{cc}-Fallback"] + members,
-                }
-            )
-            groups.append(
-                {
-                    "name": f"{cc}-Auto",
-                    "type": "url-test",
-                    "proxies": members,
-                    "url": url,
-                    "interval": self.url_test_interval,
-                    "tolerance": self.url_test_tolerance,
-                    "lazy": True,
-                    "expected-status": 200,
-                    "max-failed-times": 3,
-                }
-            )
-            groups.append(
-                {
-                    "name": f"{cc}-Fallback",
-                    "type": "fallback",
-                    "proxies": members,
-                    "url": url,
-                    "interval": self.url_test_interval,
-                    "lazy": True,
-                    "expected-status": 200,
-                    "max-failed-times": 3,
-                }
-            )
-        return groups
-
 _BOOL_PLUGIN_OPTS = {"mux", "tls", "skip-cert-verify", "fast-open"}
```
<!-- END_GIT_DIFF -->

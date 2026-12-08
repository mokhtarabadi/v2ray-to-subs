# Architectural Decisions: systemd

## 2026-11-25 ADR-001: Per-user units with global mihomo binary

- **Context:** User needs unattended config regeneration (every 6h) and a mihomo runtime with a local dashboard, without root/system-wide install. Mihomo is already installed globally.
- **Decision:** Use per-user systemd units under `~/.config/systemd/user/`. Mihomo binary path resolved via `which mihomo` (/usr/bin/mihomo). Config dir `~/.config/mihomo` holds yaml + ui + cache.db for stable selection persistence.
- **Consequences:** Timers require lingering for post-logout runs; units are user-scoped; secret appears in generation process line briefly (local dev scope).
- **Rollback:** Remove three unit files from `~/.config/systemd/user/`, `daemon-reload`; remove `--no-allow-lan` flag if no longer needed.

## 2026-11-25 ADR-002: Tolerant auto-reload after generation

- **Context:** Regeneration should refresh mihomo without a full restart, but mihomo may be inactive during generation.
- **Decision:** Use `ExecStartPost=-/usr/bin/systemctl --user reload mihomo.service` (dash prefix makes failure non-fatal). Soft reload via SIGHUP (ExecReload) for manual use.
- **Consequences:** No restart storm; inactive mihomo is skipped; group/node selection persists via cache.
- **Rollback:** Remove ExecStartPost line; reload becomes manual only.

## 2026-11-25 ADR-003: Additive --no-allow-lan CLI flag

- **Context:** Config generation must disable LAN listen, but `--allow-lan` defaults True with store_true (no way to disable via CLI).
- **Decision:** Add `--no-allow-lan` (store_false, dest=allow_lan) sharing the same destination. Default stays True for backward compatibility.
- **Consequences:** Zero behavior change for existing callers; new flag enables loopback-only bind.
- **Rollback:** Remove the new add_argument block.

## 2026-12-07 ADR-004: Credential-free exit checker as a separate unit

- **Context:** The operator requires a periodic service that keeps mihomo on a proxy exit likely to work with Google AI Studio, but forbids providing any Google session, cookie, API key, or credential. A signed-in browser region check is therefore impossible. Installed mihomo v1.19.34 also ignores body/method/header health-check keys, so mihomo cannot judge the country wall by itself.
- **Decision:** Add `proxy_checker.py` and a per-user `proxy-check.service` plus a 10-minute timer. The checker scores each per-proxy mixed listener with a dummy-key Gemini API probe (400 pass, 403 refused), a conservative country gate, ip-api hosting/proxy/mobile flags, and repeated latency samples. It selects the lowest-latency passing node through the mihomo REST API, reading the controller secret from the generated config. No new dependencies and no Google credentials are used; only the local controller secret from the generated config is sent to localhost.
- **Consequences:** Bad or refused exits are filtered automatically, but a passing score cannot prove that a signed-in AI Studio prompt will succeed; this limit is documented in README and task files. The checker adds periodic REST selection beside the existing 6-hour generator.
- **Rollback:** Remove `proxy_checker.py`, its tests, the two new unit files, and this ADR; keep the existing generator and mihomo service unchanged.
- **2026-12-07 hotfix:** `probe_url` now preserves HTTPError status codes so the 400 verdict is observable; the country gate fails closed on `country-unknown`, and latency, listener port, worker, timeout and sample parsing are hardened. Six regression tests cover these paths.

## 2026-12-07 ADR-005: Reload without ordering deadlock, longer checker cadence, snapshot state, external secret

- **Context:** `proxy-gen.service` used `systemctl reload mihomo.service` in `ExecStartPost` while `mihomo.service` declares `After=proxy-gen.service`, so the reload job waited on the running generator and the checker start queued behind both. Observed checker runs take ~11.5 minutes against a 10-minute timer, leaving no idle gap. The checker kept no history across refreshes, and the 32-character controller secret was baked into the tracked unit.
- **Decision:** `ExecStartPost` refreshes mihomo through its own REST API (`PUT /configs`, in-place reload, HTTP 204) instead of any systemctl reload or kill, so generation never waits on or blocks the mihomo unit. The checker timer moves to 30 minutes with `--timeout 5 --workers 60`. The checker persists a JSON snapshot keyed by protocol + normalized host + port with per-node verdict, latency, country and timestamps; stale entries are pruned and a recently passing node still present is used when no node passes. The secret moves to `~/.config/mihomo/controller-secret` (mode 600) loaded via `EnvironmentFile`; the tracked unit carries only `${MIHOMO_CONTROLLER_SECRET}`.
- **Consequences:** Scheduled generation completes without blocking mihomo or the checker; the checker keeps history across pool refreshes; the tracked repo no longer contains the secret value.
- **Rollback:** Restore the previous `ExecStartPost` reload line, the 10-minute timer, and the baked-secret `ExecStart`; delete the state file handling and the secret file reference.

## 2026-12-07 ADR-006: Tailnet exit-node traffic through interface-only TUN

- **Context:** The operator wants Tailnet peers that select this host as exit node to egress through the checker-selected proxy, while host traffic stays on its own default route and the proxy checker keeps working. Mihomo `auto-route` would reroute the whole host, so steering must stay external.
- **Decision:** Enable TUN in interface-only mode (`enable`, auto-route off, auto-redirect off, gvisor, IPv6 `inet6-address`), enable IPv6 in the generator, and add `mihomo_tailnet_route.py` plus a root system unit. The script marks only packets ingressing on `tailscale0` from `100.64.0.0/10` toward public destinations (mark `0x10000`), steering them via ip rule 5100 into table 2022 whose default route is the TUN device. Host-originated traffic is never marked. The mihomo binary carries `cap_net_admin,cap_net_raw` file capabilities so the user service can create the TUN device; the host is advertised as exit node and approved in the admin console.
- **Consequences:** Peer exit traffic follows the checker's PROXY selection; host default route and DNS are untouched. Tailscale's own rules (5210–5270) are avoided; IPv6 peers are dropped by nft until mihomo-side v6 policy is added.
- **Rollback:** Disable `--tun`/`--ipv6` in the generator unit, stop and disable the system steering unit, remove caps with `setcap -r`, and unadvertise the exit node.

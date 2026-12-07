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

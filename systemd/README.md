# systemd (user units plus one system steering unit)

Owned files for per-user systemd units:

- `proxy-gen.service` — oneshot config generator (LAN on by default, TUN interface-only on, IPv6 on, secret from `EnvironmentFile`, refresh via mihomo REST API `PUT /configs`).
- `proxy-gen.timer` — fires at 00, 06, 12 and 18 local time (OnCalendar, no persistent stamp).
- `mihomo.service` — per-user mihomo runtime (local dashboard, HUP reload, stable cache, TUN device created via file capabilities).
- `proxy-check.service` — oneshot exit checker; selects a passing node through the mihomo REST API (timeout 5, 60 workers, state file).
- `proxy-check.timer` — fires every 30 minutes (OnBootSec 15min, Persistent).

System unit (installed under `/etc/systemd/system/`, needs root):

- `mihomo-tailnet-route.service` — steers Tailnet exit-node peer traffic into the mihomo TUN device (nft mark + ip rule + table 2022). Host traffic is never marked and keeps the main table.

## Invariants

- Generator, mihomo and checker units are per-user (`~/.config/systemd/user/`); the tailnet steering unit is system-wide by necessity (root-owned routing and nftables).
- Mihomo binds loopback only (127.0.0.1:9090); the controller secret lives in `~/.config/mihomo/controller-secret` (mode 600), never in the tracked unit.
- Config generation enables LAN listen (default `--allow-lan`); TUN is interface-only (`--tun`, auto-route off) and IPv6 is on (`--ipv6`).
- Last selected group/node persists across restarts via `store-selected` + `cache.db`.
- Auto-reload after generation is tolerant (ignored if mihomo inactive).
- Mihomo binary path resolved globally via `which mihomo` (currently `/usr/bin/mihomo`); it carries `cap_net_admin,cap_net_raw` file capabilities so the user service can create the TUN device.
- The checker uses no Google account, cookie, session, or API key; it reads the controller secret from the generated config.
- The checker scores exits through the generated mixed listeners and leaves the current selection unchanged when none pass.
- AI Studio prompt success cannot be proven without credentials; the checker filters bad exits only.
- Tailnet steering marks only packets ingressing on `tailscale0` from the CGNAT range toward public destinations; rule priority 5100 stays clear of Tailscale's own 5200–5270 rules.

See `docs/systemd-setup.md` for full install/verify/rollback steps.

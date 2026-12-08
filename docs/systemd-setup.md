# Systemd User Units Setup (Mihomo + Config Generator)

This document is the single source of truth for installing and running the
per-user systemd units that (1) regenerate the mihomo config every 6 hours
with LAN listen and TUN disabled, and (2) run mihomo from the generated config
with a local-only dashboard.

## Prerequisites

- Python 3.8+ with `pip install -r requirements.txt` (or use `.venv`).
- mihomo installed globally (e.g. `/usr/bin/mihomo`). Verify with `command -v mihomo`.
- systemd user instance available (`systemctl --user` works).

## Paths

| Purpose | Path |
|---|---|
| Repo | `$HOME/v2ray-to-subs` |
| Mihomo config dir | `~/.config/mihomo` |
| Clash output | `~/.config/mihomo/clash_config.yaml` |
| Mihomo binary | `/usr/bin/mihomo` (resolved via `which mihomo`) |
| Unit files (repo) | `systemd/user/proxy-gen.service`, `proxy-gen.timer`, `mihomo.service`, `proxy-check.service`, `proxy-check.timer` |
| Checker script | `$HOME/v2ray-to-subs/proxy_checker.py` |
| Unit files (runtime) | `~/.config/systemd/user/` |

## Install (per-user, no root)

1. Create the mihomo config directory:
   ```bash
   mkdir -p ~/.config/mihomo
   ```
2. Create the controller secret file (mode 600, never committed):
   ```bash
   umask 077
   printf 'MIHOMO_CONTROLLER_SECRET=' > ~/.config/mihomo/controller-secret
   openssl rand -hex 16 >> ~/.config/mihomo/controller-secret
   chmod 600 ~/.config/mihomo/controller-secret
   ```
3. Copy the five unit files into the user systemd directory:
   ```bash
   mkdir -p ~/.config/systemd/user
   cp $HOME/v2ray-to-subs/systemd/user/proxy-gen.service ~/.config/systemd/user/
   cp $HOME/v2ray-to-subs/systemd/user/proxy-gen.timer ~/.config/systemd/user/
   cp $HOME/v2ray-to-subs/systemd/user/mihomo.service ~/.config/systemd/user/
   cp $HOME/v2ray-to-subs/systemd/user/proxy-check.service ~/.config/systemd/user/
   cp $HOME/v2ray-to-subs/systemd/user/proxy-check.timer ~/.config/systemd/user/
   ```
3. Reload the user daemon:
   ```bash
   systemctl --user daemon-reload
   ```
4. Enable and start the timers and mihomo service:
   ```bash
   systemctl --user enable --now proxy-gen.timer
   systemctl --user enable --now mihomo.service
   systemctl --user enable --now proxy-check.timer
   ```
5. (Optional) Enable lingering so timers survive logout:
   ```bash
   loginctl enable-linger $USER
   ```
   Verify with `loginctl show-user $USER --property=Linger`.

## Verify

```bash
# Compile checks
python3 -m py_compile $HOME/v2ray-to-subs/proxy_converter.py
python3 -m py_compile $HOME/v2ray-to-subs/proxy_checker.py

# CLI flag present
python3 $HOME/v2ray-to-subs/proxy_converter.py --help | grep no-allow-lan

# Dry generation (LAN on by default, TUN off); secret read from the protected file
. $HOME/.config/mihomo/controller-secret
python3 $HOME/v2ray-to-subs/proxy_converter.py --controller-secret "$MIHOMO_CONTROLLER_SECRET" \
  --clash-out /tmp/proxy-gen-test-clash.yaml

# Checker dry run (scores exits but does not change the mihomo selection)
python3 $HOME/v2ray-to-subs/proxy_checker.py --config /tmp/proxy-gen-test-clash.yaml --dry-run

# Unit validation
systemd-analyze verify ~/.config/systemd/user/proxy-gen.service ~/.config/systemd/user/proxy-gen.timer ~/.config/systemd/user/mihomo.service ~/.config/systemd/user/proxy-check.service ~/.config/systemd/user/proxy-check.timer

# Timer cadence
systemctl --user list-timers proxy-gen.timer proxy-check.timer

# Confirm no system-wide user units (the tailnet steering unit is system-wide by design)
test ! -e /etc/systemd/system/proxy-gen.service && test ! -e /etc/systemd/system/mihomo.service && test ! -e /etc/systemd/system/proxy-check.service && echo "no system user units"
```

## Operations

- **Timer status:** `systemctl --user status proxy-gen.timer` and `systemctl --user status proxy-check.timer`
- **Service status:** `systemctl --user status proxy-gen.service`, `systemctl --user status proxy-check.service` and `systemctl --user status mihomo.service`
- **Manual regeneration:** `systemctl --user start proxy-gen.service`
- **Manual recheck:** `systemctl --user start proxy-check.service`
- **Logs:** `journalctl --user -u proxy-gen.service -f`, `journalctl --user -u proxy-check.service -f` and `journalctl --user -u mihomo.service -f`
- **Soft reload (no restart):** `systemctl --user reload mihomo.service` (sends SIGHUP)
- **Dashboard:** http://127.0.0.1:9090/ui (secret from `~/.config/mihomo/controller-secret`)

## Behavior notes

- TUN runs interface-only (`--tun` with `auto-route: false`): the `mihomo` device exists for Tailnet peer steering, but the host default route is untouched. See the Tailnet exit node section below.
- LAN listen is enabled (default `--allow-lan`), so `bind-address` is `*` and the mixed port (8118) serves LAN clients.
- Last selected proxy group/node is persisted via `profile.store-selected` (mihomo), surviving restarts.
- Auto-reload after each generation is tolerant: if mihomo is inactive, the reload is ignored (no failure).
- Zashboard dashboard is downloaded by mihomo on first start into `~/.config/mihomo/ui`.
- The checker uses no Google credentials: a dummy-key Gemini API probe, country gate, IP ownership flags and repeated latency samples. It cannot prove a signed-in AI Studio prompt will succeed.
- The checker reads the controller secret from the generated config and leaves the current mihomo selection unchanged when no exit passes.

## Troubleshooting

- **Timer stops after logout:** enable lingering with `loginctl enable-linger $USER`.
- **Binary path drift:** re-run `command -v mihomo` and update `ExecStart` in `mihomo.service`, then `daemon-reload`.
- **Secret visibility:** the secret now lives in `~/.config/mihomo/controller-secret` (mode 600) and is passed via `EnvironmentFile`; it no longer appears in the tracked unit, though it is briefly visible in the process list during generation.
- **Large feeds:** many nodes expand config size; monitor client memory.

## Tailnet exit node (optional, needs root once)

Peers that select this host as their Tailscale exit node egress through the checker-selected proxy, while host traffic stays on its own default route.

```bash
# One-time privileged setup (binary caps, route script, system unit, forwarding)
sudo setcap cap_net_admin,cap_net_raw=+ep /usr/bin/mihomo
sudo install -m 0755 -o root -g root mihomo_tailnet_route.py /usr/local/bin/mihomo-tailnet-route
sudo install -m 0644 -o root -g root systemd/mihomo-tailnet-route.service /etc/systemd/system/mihomo-tailnet-route.service
printf 'net.ipv4.ip_forward = 1\nnet.ipv6.conf.all.forwarding = 1\n' | sudo tee /etc/sysctl.d/99-tailscale.conf
sudo sysctl -p /etc/sysctl.d/99-tailscale.conf
sudo systemctl daemon-reload
sudo systemctl enable --now mihomo-tailnet-route.service
sudo tailscale set --advertise-exit-node
# Then approve the exit node in the admin console (Machines -> Edit route settings -> Use as exit node).
```

Design: mihomo TUN runs interface-only (`auto-route: false`), so it creates the device but injects no routes. A root watcher marks only peer packets ingressing on `tailscale0` from `100.64.0.0/10` toward public destinations and steers them via ip rule 5100 into table 2022 (default via the TUN device). Rule 5100 clears Tailscale's own 5210-5270 rules; host traffic is never marked. IPv6 peer traffic is dropped by nft until mihomo-side v6 policy is added. Rollback: disable `--tun`/`--ipv6` in `proxy-gen.service`, stop the system unit, `sudo setcap -r /usr/bin/mihomo`, and unadvertise the exit node.

## Rollback

```bash
systemctl --user disable --now proxy-gen.timer proxy-check.timer mihomo.service
rm -f ~/.config/systemd/user/proxy-gen.service ~/.config/systemd/user/proxy-gen.timer ~/.config/systemd/user/mihomo.service ~/.config/systemd/user/proxy-check.service ~/.config/systemd/user/proxy-check.timer
systemctl --user daemon-reload
# Optional: remove proxy_checker.py, its tests and docs if the generator alone is wanted
```

## Deb download links (reference)

- Mihomo v1.19.34 (latest stable, no official .deb — .gz only):
  https://github.com/MetaCubeX/mihomo/releases/download/v1.19.34/mihomo-linux-amd64-v3-go124-v1.19.34.gz

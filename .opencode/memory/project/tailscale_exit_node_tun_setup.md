---
tags: [tailscale, tun, exit-node, mihomo, ipv6, caps, systemd]
---

# Tailnet exit node via interface-only mihomo TUN

This host is a Tailscale exit node (approved in admin console). Peer exit traffic enters on tailscale0 and is steered into the mihomo TUN device by the root system unit mihomo-tailnet-route (nft mark 0x10000 + ip rule 5100 + table 2022). Host traffic is never marked and keeps its own default route. mihomo TUN is interface-only (auto-route false, auto-redirect false, gvisor, IPv6 inet6-address). Generator passes --tun --ipv6. Binary /usr/bin/mihomo has cap_net_admin,cap_net_raw file caps so the user service creates the TUN device. IPv6 peer traffic is dropped by nft until mihomo-side v6 policy is added. Rule 5100 avoids Tailscale's own 5210-5270 policy rules.

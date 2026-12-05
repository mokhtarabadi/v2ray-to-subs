---
tags: [config, mihomo, proxy-groups, dns, cache]
---

# Task 27 locked constraints for proxy_converter.py (updated by tasks 36/37)

- Final MATCH route stays PROXY (not DIRECT).
- Dashboard UI: Zashboard (external-ui-url zip).
- Cache size: 4096 for mihomo (cache-size).
- Keep Load Balance group (interval 60, consistent-hashing).
- Minimal DNS: mihomo arc cache 4096 + fake-ip.
- No geo artifacts (geox-url, geo-auto-update removed); no custom DNS resolvers.
- Default subscription URL: https://raw.githubusercontent.com/barry-far/V2ray-config/main/All_Configs_Sub.txt.
- Country-based proxy groups and checker.surfshield.org health checks removed (task 37): PROXY contains only Auto, Load Balance, Fallback, and individual nodes.
- Sing-box generation removed (task 31): Clash/mihomo only.

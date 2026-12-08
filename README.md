# V2Ray Subscription Parser — Clash (Mihomo) Config Generator

A lightweight Python CLI that turns V2Ray subscription links into a ready-to-run
mihomo (Clash.Meta) configuration. It is a **V2Ray subscription parser** and
**Clash Mihomo config generator**. Feed it one or more subscription URLs and it
downloads, decodes, deduplicates, and converts proxy share links into
`clash_config.yaml`.

Supported protocols: **VMess, VLESS, Trojan, Shadowsocks, Hysteria / Hysteria2,
TUIC**, and SOCKS. It handles V2RayN, DuckSoft, SS-Android, and base64-encoded
subscription formats, plus transports TCP, WebSocket, HTTP, gRPC, and HTTPUpgrade
with TLS, Reality, ECH, and uTLS fingerprinting.

## Why use this converter

- **Pure converter, no sidecar.** No balancer service, systemd timer, external
  checker, or dashboard plugin. It generates config files and exits.
- **Stable node names.** Proxies are named by an identity hash of protocol +
  host + port, so names stay constant when a feed reshuffles its remarks.
- **Safe YAML output.** Hex and opaque scalars such as REALITY `short-id` are
  double-quoted so Go-YAML does not misread them as floats.
- **TUN is off by default.** Loopback-only unless you opt in with `--tun`.

## Installation

Requires Python 3.8 or newer.

```bash
git clone <repository-url>
cd v2ray-to-subs
pip install -r requirements.txt
```

Runtime dependency: `PyYAML`. The converter uses only the Python standard
library plus PyYAML (HTTP downloads use `urllib.request`, not `requests`).

## Usage

```bash
# Default subscription (barry-far All_Configs_Sub) -> clash_config.yaml
python3 proxy_converter.py

# One or more subscription URLs; fragment #Name becomes the profile title
python3 proxy_converter.py "https://example.com/sub#MyProfile"
python3 proxy_converter.py "https://a.example/sub" "https://b.example/sub"

# Write to a custom path
python3 proxy_converter.py --clash-out out.yaml

# System-wide routing (needs root / CAP_NET_ADMIN) and LAN access
python3 proxy_converter.py --tun --allow-lan

# Keep only the first proxy per server host
python3 proxy_converter.py --unique-host

# Protect the mihomo controller (flag or MIHOMO_CONTROLLER_SECRET env)
python3 proxy_converter.py --controller-secret "YOUR-SECRET"
```

### CLI options

| Option | Meaning |
| --- | --- |
| `urls` | Subscription URL(s); `#Name` fragment sets the profile title |
| `--clash-out PATH` | Clash output path (default `clash_config.yaml`) |
| `--tun` | Enable TUN inbound; **off by default** |
| `--allow-lan` | Allow LAN clients and bind to all interfaces (on by default) |
| `--no-allow-lan` | Disable LAN listen and bind to 127.0.0.1 only |
| `--controller-secret SECRET` | mihomo controller secret, or set `MIHOMO_CONTROLLER_SECRET` |
| `--health-url URL` | Health-check URL for `Auto`/`Load Balance`/`Fallback` (default `https://www.gstatic.com/generate_204`) |
| `--health-expected-status N` | HTTP status treated as healthy for `--health-url` (default `204`) |
| `-v`, `--verbose` | Verbose logging |
| `--unique-host` | Keep only the first proxy per server host |
| `--per-proxy-ports` | Emit one mixed (socks+http) inbound per proxy on ports starting at 18000 (base + index), steering all traffic through that proxy. Off by default. |

Run `python3 proxy_converter.py --help` for the authoritative flag list.

## Generated configuration structure

### Clash / Mihomo (`clash_config.yaml`)

- Mixed HTTP/SOCKS proxy on port `8118`, Fake-IP DNS on `127.0.0.1:1053`.
- Optional TUN (`stack: gvisor`, DNS hijack on `any:53`) enabled only with
  `--tun`.
- Proxy groups: **PROXY** (manual `select`), **Auto** (url-test), **Load
  Balance** (consistent hashing), and **Fallback** — PROXY contains `Auto`,
  `Load Balance`, `Fallback`, then the individual nodes.
- DNS resolver is Cloudflare (`1.1.1.1`); no Google resolvers.
- Rules: private/LAN ranges go `DIRECT`, everything else matches `PROXY`.

### Validate before deploying

```bash
mihomo -t -f clash_config.yaml
```

## TUN mode

TUN is disabled by default. Pass `--tun` to create the TUN inbound; it needs
root or `CAP_NET_ADMIN`. Without it, the converter emits loopback-only inbounds
and does not change the host default route.

## Proxy groups and balancing

Generated Clash configs include four groups: `PROXY` (manual selection), `Auto`
(latency-based url-test), `Load Balance` (consistent-hashing load balancing),
and `Fallback`. These are standard mihomo proxy groups embedded in the YAML — no
external balancer, database, or timer is installed with this tool. Select a
group in your client to switch behavior.

The health-check URL and expected status for `Auto`, `Load Balance`, and
`Fallback` are configurable: `--health-url https://openrouter.ai/api/v1/models
--health-expected-status 200` keeps only nodes that can reach OpenRouter.
Defaults remain gstatic and 204 for backward compatibility. `Auto` and
`Fallback` check continuously every 120s (not lazily), so a node that stops
working is replaced automatically; `Load Balance` checks every 60s.

## Credential-free AI Studio exit checker

`proxy_checker.py` is an optional companion that keeps mihomo on a proxy exit
likely to work with Google AI Studio. It needs **no Google account, cookie,
session, or API key**.

```bash
# Score exits and select the best passing node
python3 proxy_checker.py --config ~/.config/mihomo/clash_config.yaml

# Score only, without changing the mihomo selection
python3 proxy_checker.py --config ~/.config/mihomo/clash_config.yaml --dry-run
```

It uses the per-proxy mixed listeners from `--per-proxy-ports` and scores every
exit with a dummy-key Gemini API probe (400 accepted, 403 refused), a
conservative country gate, `ip-api.com` hosting/proxy/mobile flags, repeated
latency samples, and strict-service checks through
`aistudio.google.com/welcome`, `aistudio.google.com/docs/available-regions`,
`gemini.google.com/app`, Docker Hub token and GitHub API endpoints. The
lowest-latency passing node is selected through the mihomo REST API; when none
pass, the current selection is unchanged.
`--blocked-countries` overrides the country gate and `--allow-mobile` permits
mobile exits.

**Limit:** Google decides AI Studio availability for a signed-in account after
the page loads. Google's own troubleshooting lists unsupported region,
VPN/proxy routing, Terms of Service, multiple signed-in accounts, age and
account verification as separate gates. No credential-free HTTP endpoint can
prove AI Studio access; the strict checks raise confidence but cannot replace
a signed-in browser verdict. A prompt-level failure also needs a Google
session to observe, and it is deliberately not used here.

With the per-user units installed, `proxy-check.timer` runs the checker every
10 minutes while `proxy-gen.timer` regenerates the config every 6 hours. See
`docs/systemd-setup.md`.

## Deduplication and multiple feeds

The converter accepts one or more subscription URLs as positional arguments.
Each feed is downloaded separately; a feed that fails to download is skipped with
a warning, and generation continues with the feeds that succeeded. Successful
feeds are parsed into one merged pool and written to a single output file. A
single feed keeps the same behavior as before.

Two kinds of duplicates are removed:

- **Exact duplicates are always removed.** Identical raw share links are skipped
  with a `seen` set, so the same link appearing twice in a feed is emitted once.
- **Same-host duplicates are optional.** Pass `--unique-host` to keep only the
  first proxy per server host. With one feed this is applied during parsing;
  with multiple feeds it is applied to the merged pool after all feeds are
  parsed, so a host repeated across different feeds is also reduced to one
  entry.

Node names are identity hashes of protocol + host + port, so even without
`--unique-host` multiple links pointing at the same server share a stable name.

```bash
# Merge two feeds and drop repeated hosts across both
python3 proxy_converter.py \
  "https://a.example/sub#FeedA" \
  "https://b.example/sub#FeedB" \
  --unique-host
```

## FAQ

**Does it need xray or a local sidecar?** No. The generated Clash config
carries the subscription nodes directly and uses TUN + Fake-IP DNS. There is no
Iran/CN geo bypass or process bypass.

**Can I merge feeds?** Yes. Pass multiple URLs on the command line; they are
downloaded separately, merged, and deduplicated.

**Why do node names look like hashes?** Names are `{proto}-{12hex}` derived from
server + port so they remain stable across feed refreshes; the provider remark is
retained for humans.

**Where does the config go?** By default to `clash_config.yaml` in the current
directory. Override with `--clash-out`.

**Is there a dashboard?** The generated Clash config exposes the standard mihomo
external controller; set a secret before exposing it on a network.

## License

MIT — see [LICENSE](LICENSE).

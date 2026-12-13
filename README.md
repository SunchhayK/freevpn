# us-proxy

A local HTTP forward proxy that routes your traffic through a free egress in
the country you pick (the United States by default). Point any browser, CLI
tool or the macOS system proxy at `http://127.0.0.1:8080` and sites see an IP
address in that country.

Everything is standard-library Python 3.11+ — no pip installs — with optional
external binaries (`tor`, `openvpn`) for the backends that need them.

## How it works

`us-proxy` binds a small asyncio proxy on `127.0.0.1:8080`. It handles plain
HTTP requests and HTTPS `CONNECT` tunnels. For each connection it picks an
upstream egress according to the mode:

| Mode | Upstream |
| --- | --- |
| `auto` (default) | Tor first (guaranteed exit in the selected country); falls back to the validated live proxy pool |
| `pool` | Live, validated public HTTP proxies for the selected country with automatic failover |
| `tor` | A local Tor daemon pinned to the selected country's exit nodes (`ExitNodes {us}` by default) |
| `direct` | No upstream; useful for testing the proxy itself |

Failover happens **before** the `200 Connection Established` is sent to the
client, so a dead public proxy never leaves you with a half-open tunnel. The
next candidate is tried transparently.

There is also a VPNGate client for the non-proxy path: it downloads free
public VPNGate profiles, filters for the chosen country's servers, and exports
an `.ovpn` you can import into OpenVPN, Tunnelblick or Viscosity. `vpngate
share` serves that profile over your LAN, with a QR code, so an iPhone or a
Windows PC can import it without a cable.

## Choosing an egress country

Every mode defaults to `US` but accepts a country as either an ISO alpha-2 code
or a name/alias (`SG`, `singapore`, `uk`, `United Kingdom`, ...):

```bash
./us-proxy countries                 # the selectable countries and their aliases
./us-proxy countries --live          # also list the countries VPNGate has relays in
./us-proxy vpn countries             # same live list, as a VPNGate-tunnel helper

./us-proxy vpn start --country SG    # system-wide tunnel through Singapore
./us-proxy vpn start -c singapore    # names and aliases work too
./us-proxy start --country SG        # local proxy (+ pool/Tor) egressing in SG
./us-proxy start --daemon -c SG
./us-proxy tor start --country SG    # tor --ExitNodes {sg} --StrictNodes 1
./us-proxy pool list --country SG    # scrape the SG public proxy lists
./us-proxy vpngate list --country SG # SG VPNGate OpenVPN relays
./us-proxy vpngate export --country SG --index 0 --output sg.ovpn
./us-proxy test --country SG         # verify the running proxy's egress country
```

`--country` / `-c` is accepted by `start`, `test`, `pool list`, `pool refresh`,
`vpngate list`, `vpngate export`, `vpn list`, `vpn start`, `vpn status`, `vpn
rotate` and `tor start`. An unrecognised value stops the command with a hint
instead of silently falling back. `vpn status` and `vpn rotate` read the
country from the last tunnel start, so a running SG tunnel is remembered.

## Requirements

- Python 3.11+
- Optional: `tor` (`brew install tor`) for `--mode tor` / `auto`
- Optional: `openvpn` (`brew install openvpn`) to use exported profiles or the `vpn` commands

Everything portable — the local proxy, the pool, Tor, VPNGate listing and
profile export/share — runs on macOS, Linux and Windows. Two features are
macOS-only, and only they need macOS:

- `us-proxy mac ...` (system proxy control, via `networksetup`)
- `us-proxy vpn ...` (system-wide OpenVPN tunnel with DNS and a `pf` kill
  switch, via two admin prompts on `vpn start` and one on `vpn stop`)

On Windows, run the CLI as `py -3 us-proxy <command>` or use the bundled
`us-proxy.cmd`; on any platform `python3 -m us_proxy <command>` works too. See
[Phones and Windows](#phones-and-windows) to put the free tunnel on an iPhone
or a Windows PC.

## Quick start

```bash
# Start the proxy in the foreground on 127.0.0.1:8080
./us-proxy start

# Verify the egress is in the United States
curl -x http://127.0.0.1:8080 https://ipinfo.io
```

Run it in the background instead:

```bash
./us-proxy start --daemon
./us-proxy status      # proxy state, direct IP, proxied IP, macOS proxy state
./us-proxy test        # one-shot connectivity check through the proxy
./us-proxy stop
```

### Checking what the world sees

```bash
# Without the proxy
curl https://ipinfo.io

# Through the proxy
curl -x http://127.0.0.1:8080 https://ipinfo.io

# Or let us-proxy do the comparison
./us-proxy status
```

`./us-proxy status` prints the local proxy state (running/stopped, PID, port,
mode), your direct public IP, the proxied public IP (when running), whether the
egress is in the US, and the current macOS system proxy setting.

## Routing traffic through it

### Option 1: one-click macOS system proxy

```bash
./us-proxy mac on                 # auto-detect the active network service
./us-proxy mac on --port 8080     # explicit port
./us-proxy mac on --service "Wi-Fi"
./us-proxy mac status
./us-proxy mac off
```

`mac on` sets both the HTTP and HTTPS web proxies for the active service. It
affects apps that honour the system proxy (Safari, Chrome, many native apps);
it does not transparently capture every socket.

### Option 2: browser proxy settings

Chrome / Chromium (uses the system proxy on macOS by default, or launch a
dedicated profile):

```bash
open -a "Google Chrome" --args \
  --proxy-server="http://127.0.0.1:8080" \
  --user-data-dir=/tmp/us-proxy-profile
```

Firefox: Settings → Network Settings → Manual proxy configuration, then set
both HTTP and HTTPS proxies to `127.0.0.1` port `8080`.

Safari: Safari → Settings → Advanced → Proxies, or simply use
`./us-proxy mac on`.

### Option 3: terminal and CLI tools

Most tools honour the standard proxy environment variables:

```bash
export HTTP_PROXY=http://127.0.0.1:8080
export HTTPS_PROXY=http://127.0.0.1:8080
export ALL_PROXY=http://127.0.0.1:8080
export NO_PROXY=localhost,127.0.0.1

curl -x http://127.0.0.1:8080 https://ipinfo.io
git -c http.proxy=http://127.0.0.1:8080 clone https://github.com/...
```

Unset them (or open a new shell) to go back to your normal route.

## Modes explained

### `auto`

Tries the local Tor daemon first, since a pinned Tor exit gives a reliable
address in the selected country. If Tor is not running, it uses the live
validated proxy pool for that country. Use this when you just want an IP in the
chosen country with as little setup as possible.

### `pool`

Scrapes free public HTTP proxy lists for the selected country, validates every
candidate with a short `CONNECT` probe, keeps the fastest responders, and
rotates through them with automatic failover. Public proxies are volatile, so
expect some churn:

```bash
./us-proxy start --mode pool --pool-size 5
./us-proxy pool refresh --limit 10
./us-proxy pool list
./us-proxy pool list --country SG       # scrape and validate SG proxies
```

### `tor`

Starts/stops a Tor daemon restricted to the selected country's exit nodes and
proxies through its SOCKS port:

```bash
./us-proxy tor start      # launches tor --ExitNodes {us} --StrictNodes 1
./us-proxy tor status
./us-proxy start --mode tor
./us-proxy tor stop
./us-proxy tor start --country SG       # tor --ExitNodes {sg} --StrictNodes 1
```

Tor is slower than direct connections but does not depend on flaky public
proxies. `auto` uses it when available.

### `vpngate`

Free public OpenVPN profiles published by VPNGate, filtered to the selected
country:

```bash
./us-proxy vpngate list --limit 10
./us-proxy vpngate list --country SG          # SG relays only
./us-proxy vpngate export --index 0 --output us-vpn.ovpn
./us-proxy vpngate export --country SG --output sg-vpn.ovpn
```

Import the resulting `.ovpn` into OpenVPN, Tunnelblick or Viscosity. This is
the system-wide option (all traffic), not a proxy, and you must start/stop the
VPN yourself.

VPNGate profiles ship `auth-user-pass` commented out, and every relay accepts
the same public `vpn`/`vpn` login. Add `--embed-credentials` to bake it in, so
the importing client never prompts:

```bash
./us-proxy vpngate export --embed-credentials --output us-vpn.ovpn
```

To hand the profile to a phone or another computer without a cable or cloud
drive, `vpngate share` writes the profile (credentials embedded) and serves it
over your LAN, printing a URL and a scannable QR code:

```bash
./us-proxy vpngate share            # serve US profile on all interfaces
./us-proxy vpngate share --once     # stop after the first download
./us-proxy vpngate share --index 2 --country SG
./us-proxy vpngate share --timeout 120 --port 8099
```

The server answers only that one file (`/` and the profile's own name at the
root), is unauthenticated, and is meant for a trusted local network while the
import takes seconds. Steps for each client are in
[Phones and Windows](#phones-and-windows).

### `vpn`

`./us-proxy vpn start` picks the best free OpenVPN relays for the selected
country across four ungated, no-account providers (`vpngate`, `vpngate-mirror`,
`riseup`, and `coopvpn`), writes a sanitized profile to `~/.us-proxy/openvpn/`,
starts OpenVPN with an admin prompt, and verifies the egress before reporting
success.

```bash
./us-proxy vpn helper install                 # one-time admin prompt -> passwordless VPN
./us-proxy vpn helper status                  # check helper & sudoers status
./us-proxy vpn helper uninstall               # remove root helper & sudoers rule
./us-proxy vpn providers                      # list providers and live counts
./us-proxy vpn countries [--provider ID]      # countries with active relays
./us-proxy vpn list [--country CC] [--provider ID]
./us-proxy vpn start [--country CC] [--provider ID] [--server-id ID] [--switch]
./us-proxy vpn status [--no-egress]           # pid, connected relay, bytes, egress
./us-proxy vpn speedtest                      # latency + Cloudflare 1 MB throughput
./us-proxy vpn rotate [--country CC] [--provider ID]
./us-proxy vpn stop
```

Run `./us-proxy vpn helper install` once (or click **Enable One-Click**
in the menu bar app) to install `/usr/local/libexec/us-proxy-helper` and a
single-command `/etc/sudoers.d/us-proxy` entry. After that one-time setup,
connecting, disconnecting, switching countries, rotating servers, DNS switching,
and toggling the `pf` kill switch require zero administrator password prompts.

Every `vpn` subcommand also accepts `--json` for machine-readable output (e.g.
`./us-proxy vpn countries --json`, `./us-proxy vpn list --country DE --json`,
`./us-proxy vpn status --no-egress --json`).

#### macOS menu bar app

A native SwiftUI menu bar app wraps the `--json` CLI for one-click country and
server switching:

```bash
./us-proxy-menu          # launch the menu bar app (builds if needed)
./macos/build-app.sh     # build macos/build/FreeVPN.app
```

`vpn start` first stops the local HTTP proxy and turns the macOS system proxy
off, so the machine is never left pointing at a proxy that is gone. After that:

- **Two admin prompts.** OpenVPN needs root to create the `tun` device and the
  `pf` kill switch needs root to change the firewall, and a stock Mac has no
  password-less `sudo`, so `vpn start` shows the macOS administrator dialog
  twice — once to launch the tunnel, once to install the kill switch — and `vpn
  stop` shows it once, to remove it. A start that fails after the kill switch
  went in asks one more time, to take it back out. `vpn status`, `vpn list` and
  `vpn rotate`'s listing never need it.
- **Recovery is OpenVPN's own.** The merged profile lists every candidate
  remote with its own port and protocol, and `ping-restart 60` makes OpenVPN
  reconnect by itself when a relay disappears. No babysitting.
- **DNS resolves inside the tunnel.** Once `vpn start` has confirmed the
  resolver answers through the tunnel, it points the active network service at
  `1.1.1.1`, falling back to `9.9.9.9` if the first does not answer or cannot be
  set, so name lookups leave through the relay instead of your ISP. The previous
  resolvers are recorded and put back by `vpn stop`. If no candidate answers
  through the tunnel, the start is rolled back rather than left with unusable
  DNS.
- **The tunnel outlives the command, and the kill switch guards it.** OpenVPN
  runs as the launchd job `com.usproxy.vpn` (see `launchctl list | grep
  usproxy`), so it is not killed when `./us-proxy vpn start` returns. `vpn start`
  verifies the egress before it reports success; when it is not the selected
  country the tunnel is stopped and reported as rolled back instead of left
  running. Once the egress checks out, `vpn start` installs a `pf` kill switch
  (anchor `com.usproxy`) that refuses **outbound** traffic which is not the
  tunnel: only loopback, the tunnel device, DHCP, the LAN,
  link-local/multicast and the configured relays may leave, and everything else
  in IPv4 and IPv6 is refused immediately rather than left to hang. It is not
  an inbound firewall — it filters what leaves the Mac, not what arrives. The
  installed anchor's loaded rule count is verified, and zero rules counts as a
  failure that rolls the tunnel back.
- **The block ends when `vpn stop` runs, not when the tunnel dies.** An OpenVPN
  crash, a `killall`, or an interrupted stop leaves the anchor loaded and the
  host offline; that is the kill switch doing its job, and `vpn stop` removes
  the rules. Nothing here supervises the tunnel, so nothing else takes them off.
  `vpn status` keeps reporting `Kill switch : ON` even when the tunnel process
  is gone, so the cause is visible instead of looking like a broken network.
- **Manual recovery if a stop is interrupted.** `sudo pfctl -a com.usproxy -F
  rules` removes the block immediately, `sudo pfctl -d` turns `pf` off
  entirely, and `sudo pfctl -f /etc/pf.conf` reloads the configuration. The rules
  are removed by `vpn stop` and by nothing else, so run it — even after a
  crash — as soon as you no longer need the tunnel.
- **`vpn start --no-killswitch` skips only the firewall.** The tunnel still
  comes up and DNS still resolves inside it; only the packet filter rules are
  left uninstalled.
- **No Windscribe, no account.** VPNGate relays are free and public and use the
  shared `vpn`/`vpn` login. Nothing here contacts a commercial VPN provider,
  needs a subscription or a sign-in.
- **It is a tunnel, not a proxy.** While it runs, all traffic takes the selected
  country's route; the HTTP proxy and `mac on` are the lighter, per-app
  alternatives. Stop it with `./us-proxy vpn stop`.

## Phones and Windows

The iPhone cannot run the Python proxy (no background Python, no system proxy
API), and Windows support here covers the tunnel only, not the macOS-only
`mac`/`vpn` helpers. Both clients take the same artifact: a `.ovpn` profile
with the shared `vpn`/`vpn` login embedded, imported into an OpenVPN client.

### Serve a profile

Run this on the Mac, on a network the phone or PC can reach (same Wi-Fi):

```bash
./us-proxy vpngate share
```

It writes an embedded-credentials profile to
`~/.us-proxy/share/<country>-vpn.ovpn`, prints the URL and a QR code, and
serves that one file until you press Ctrl-C. Use `--once` to stop after the
first download, or `--timeout 120` to stop after two minutes.

The command fetches the live VPNGate server list before it writes the profile
and binds the port, so give it 10-30 seconds: wait until the URL and QR code
appear before opening the URL on the phone, or the request looks like a
timeout.

If the phone or PC still times out, check, in order:

- It is on the same Wi-Fi as the Mac, not cellular and not a guest SSID.
- The router is not isolating clients (guest networks often do block
  device-to-device traffic).
- No VPN is active on the phone, which can capture the route to `192.168.x.x`.
- The macOS firewall allows the Python interpreter's incoming connections
  (System Settings → Network → Firewall → Options). The prompt appears the
  first time; allowing it once is enough.

To confirm the server itself is up, open the printed URL in a browser *on the
Mac* — it should download the profile.

### If the LAN path will not work

A `192.168.x.x` URL is only reachable from the same network. If the phone is on
cellular, a guest Wi-Fi, or a hotspot or router that isolates clients from each
other, the packets never arrive and the browser or OpenVPN Connect just times
out. Two fallbacks avoid the network path entirely.

AirDrop (iPhone), from the Mac:

```bash
./us-proxy vpngate export --embed-credentials --output us-vpn.ovpn
```

Right-click `us-vpn.ovpn` in Finder → Share → AirDrop → your iPhone. Tapping it
opens OpenVPN Connect's import.

Tailscale, if the Mac and phone are both on your tailnet:

```bash
./us-proxy vpngate share --host "$(tailscale ip -4)"
```

`--host` both binds and advertises that address, so the printed URL and QR code
use the `100.x.y.z` tailnet address, which works from any network.

### iPhone / iPad

1. Install **OpenVPN Connect** from the App Store.
2. On the Mac, open the QR code the `share` command printed, or type the URL it
   printed, into the iPhone camera / Safari.
3. OpenVPN Connect offers to import the profile. Accept it.
4. Tap the profile, then toggle **Connect**. The first connect uses the
   embedded `vpn`/`vpn` login, so there is nothing to type.

### Windows

1. Install the **OpenVPN GUI** client (openvpn.net).
2. Open the URL `share` printed in a browser — the profile downloads as
   `us-vpn.ovpn`.
3. Put it in `C:\Users\<you>\OpenVPN\config\`.
4. Right-click the OpenVPN GUI tray icon, pick the profile, and **Connect**.

Windows users can also run the CLI directly:

```powershell
py -3 us-proxy vpngate export --embed-credentials --output us-vpn.ovpn
```

`us-proxy start`, `vpngate`, `pool` and `tor` work on Windows; `mac` and
`vpn start`/`stop`/`rotate` print that they are macOS-only.

## Home gateway for phones (Docker, no Tailscale)

`docker compose up -d --build` runs `freevpn-gateway`: a Linux container that
holds the OpenVPN connection to the selected country and serves a phone web app
on port `8787`. Open `http://<server-lan-ip>:8787` (or your Cloudflare Tunnel
URL) on the phone, add it to the home screen, then tap **Phone Setup**. You
can connect a phone three ways:

| Option | Works from | Phone app | Notes |
| --- | --- | --- | --- |
| **Quick Tunnel** (recommended) | 4G/5G and any Wi-Fi | Hiddify, Streisand, sing-box, v2rayNG | VLESS over WebSocket on `/ws`, same port as the web app. Import with one tap, then switch countries in FreeVPN. |
| **Direct OpenVPN** | Anywhere | OpenVPN Connect | Download a `.ovpn` for any country. Connects straight to the relay, not through the home server. Riseup/CoopVPN profiles need no login; VPNGate uses `vpn` / `vpn`. |
| **WireGuard** | Home Wi-Fi or a forwarded UDP `51820` | WireGuard | The original LAN setup. |

Quick Tunnel works through Cloudflare Tunnel because it is ordinary HTTPS/WebSocket
traffic. Set `FREEVPN_PUBLIC_URL=https://vpn.example.com` so the generated links
use your public address even when you open the app over the LAN. Phone traffic
on the Quick Tunnel only leaves the gateway through the VPN: if the relay drops
while the kill switch is on, it is blocked, and the gateway reconnects to
another relay in the same country by itself.

Environment variables (all optional; set them under `environment:` in `docker-compose.yml`):

- `FREEVPN_PUBLIC_URL`: public `https://` origin used in phone links and QR codes.
- `FREEVPN_TOKEN`: require a token for the web app and API (the app asks for it once).
- `FREEVPN_WG_LAN` / `FREEVPN_WG_PUBLIC`: WireGuard endpoints shown in the QR presets.
- `FREEVPN_ENABLE_TAILSCALE=1`: start the legacy Tailscale exit node at boot.
  It also starts when it finds an earlier Tailscale login in `/data/tailscale`.

## CLI command reference

| Command | Description |
| --- | --- |
| `us-proxy start` | Start the local proxy (default `127.0.0.1:8080`, mode `auto`) |
| `us-proxy start --daemon` | Run the proxy in the background |
| `us-proxy start --host H --port P --mode M --pool-size N` | Custom bind address, port, mode and pool size |
| `us-proxy countries [--live]` | List the selectable egress countries (`--live` also queries VPNGate) |
| `us-proxy stop [--timeout S]` | Stop the background proxy (SIGTERM, then SIGKILL) |
| `us-proxy status` | Proxy state, direct IP, proxied IP, egress check, macOS proxy state |
| `us-proxy test [--proxy URL]` | Measure a request through the proxy and report IP, country, latency |
| `us-proxy pool list [--limit N]` | Scrape, validate and list proxies with latency |
| `us-proxy pool refresh [--limit N]` | Refresh the pool and print the verified proxies |
| `us-proxy start [--host H] [--port P] [--socks-port S] [--mode M] [--rules FILE] [--auth U:P] [--daemon]` | Start the local HTTP/SOCKS5 forward proxy with optional split-tunnel rules and auth |
| `us-proxy route check\|pac ...` | Explain split-tunnel routing decisions or generate a PAC file |
| `us-proxy proxy-stats [--host H] [--port P] [--json]` | Show live traffic, connection, and upstream counters from the local proxy |
| `us-proxy geo-check [--ip IP] [--country C] [--json]` | Run multi-provider geolocation consensus with ASN and agreement score |
| `us-proxy doctor [--json] [--offline] [--strict]` | Run environment, binary, helper, firewall, DNS, and HTTPS health checks |
| `us-proxy leaktest [--country C] [--proxy URL] [--json]` | Run IPv4, IPv6, DNS, and WebRTC leak checks |
| `us-proxy metrics [--format prometheus\|json]` | Output process and proxy/gateway metrics |
| `us-proxy config path\|init\|show\|get\|set\|unset\|edit` | Manage layered TOML configuration (`~/.config/us-proxy/config.toml`) |
| `us-proxy profile list\|show\|create\|delete\|use` | Manage named configuration profiles (`--profile NAME`) |
| `us-proxy completion bash\|zsh\|fish` | Generate shell completion scripts dynamically from the CLI |
| `us-proxy reputation list\|show\|forget [--json]` | Inspect or reset persisted relay reputation scores |
| `us-proxy cache status\|clear [--json]` | Inspect or clear provider disk cache and circuit breakers |
| `us-proxy vpn-history [--limit N] [--clear] [--json]` | Inspect or clear macOS OpenVPN session history |
| `us-proxy vpn-favorites [list\|add\|remove] [--json]` | Manage ordered country/provider VPN shortcuts |
| `us-proxy vpn-watch [--interval S] [--once] [--json]` | Watch the macOS OpenVPN tunnel and auto-rotate on unexpected drops |
| `us-proxy gateway-admin [--url U] [--token T] devices\|history\|usage\|schedule\|favorites` | Manage a running Linux gateway remotely over its HTTP API |
| `us-proxy vpngate list [--limit N]` | List top VPNGate OpenVPN servers |
| `us-proxy vpngate export [--index I] [--output FILE] [--embed-credentials]` | Save an `.ovpn` profile (optionally with the shared login baked in) |
| `us-proxy vpngate share [--index I] [--country C] [--once] [--timeout S]` | Serve one profile on the LAN with a QR code, for a phone or PC |
| `us-proxy vpngate countries` | Countries VPNGate currently has OpenVPN servers in |
| `us-proxy vpn providers [--json]` | List OpenVPN providers and their live server/country counts |
| `us-proxy vpn helper install\|status\|uninstall [--json]` | Manage the one-time passwordless macOS root helper |
| `us-proxy vpn list [--country C] [--provider P] [--limit N] [--json]` | List candidate OpenVPN servers |
| `us-proxy vpn start [--country C] [--provider P] [--server-id ID] [--switch] [--servers N] [--index I] [--no-killswitch] [--json]` | Stop the local proxy, then open an OpenVPN tunnel and install the `pf` kill switch (admin prompts) |
| `us-proxy vpn status [--no-egress] [--json]` | Tunnel state, byte counters, and egress country (no admin prompt) |
| `us-proxy vpn speedtest [--json]` | Measure egress latency and download speed |
| `us-proxy vpn rotate [--country C] [--provider P] [--servers N] [--index I] [--json]` | Stop the tunnel and start it on the next servers |
| `us-proxy vpn stop [--json]` | Stop the tunnel |
| `us-proxy vpn countries [--provider P] [--json]` | Countries with active OpenVPN servers |
| `./us-proxy-menu` | Launch the native macOS SwiftUI menu bar app |
| `./macos/build-app.sh` | Build `macos/build/FreeVPN.app` |
| `us-proxy mac on [--host H] [--port P] [--service S]` | Enable the macOS HTTP/HTTPS system proxy |
| `us-proxy mac off [--service S]` | Disable the macOS HTTP/HTTPS system proxy |
| `us-proxy mac status [--service S]` | Show the macOS system proxy settings |
| `us-proxy tor start [--timeout S]` | Start Tor with the selected country's exit nodes |
| `us-proxy tor stop` | Stop the Tor daemon started by `us-proxy` |
| `us-proxy tor status` | Show Tor PID, SOCKS address and data directory |
| `us-proxy --help` | Full command and flag listing |
| `us-proxy --version` | Print the version |

`--country` / `-c` selects the egress country (code or name, default `US`) and is
accepted by `start`, `test`, `pool list`, `pool refresh`, `vpngate list`,
`vpngate export`, `vpn list`, `vpn start`, `vpn status`, `vpn rotate` and
`tor start`. Run `./us-proxy countries` to see the codes and aliases.

The proxy records its PID and bind address in `~/.us-proxy/proxy.state`, which
`stop` and `status` read. Tor keeps its state under `~/.us-proxy/tor/`. The
`vpn` tunnel keeps its profile, credentials, PID, log and last state under
`~/.us-proxy/openvpn/`. `vpngate share` writes the profile it serves under
`~/.us-proxy/share/`.

## Security and privacy

- **TLS stays end-to-end.** The proxy does not terminate TLS. For HTTPS it
  opens a raw `CONNECT` tunnel, so certificates and traffic remain between
  your client and the destination.
- **Public proxies are untrusted.** Operators of free `pool` proxies can see
  the destination hostnames you connect to, and can log or tamper with plain
  HTTP. Never send credentials or sensitive data through the pool mode without
  TLS, and do not treat a free proxy as anonymity.
- **Tor is stronger but not magic.** Tor hides your IP from the destination,
  but the exit node still sees plain-HTTP contents, and global adversaries may
  correlate traffic. It is not a guarantee of anonymity.
- **VPNGate profiles are run by volunteers.** They are useful for region
  testing, not for privacy-critical work.
- **The `vpn` tunnel is system-wide and runs OpenVPN as root.** It creates a
  `tun` device and installs a `pf` kill switch, so it needs administrator
  prompts, and it routes every app's traffic, not just the ones that honour a
  proxy. DNS resolves inside the tunnel, and the kill switch refuses
  **outbound** traffic that cannot use the tunnel (it is not an inbound
  firewall); `./us-proxy vpn stop` restores both. If the tunnel process dies on
  its own, traffic stays blocked until `vpn stop` runs — the rules are removed
  by that command and by nothing else — and `vpn status` reports `Kill switch :
  ON` even then, so the cause is visible.
- **No accounts, no telemetry.** `us-proxy` talks only to the public endpoints
  it needs: geolocation providers, VPNGate's CSV list, the public proxy lists,
  and the local Tor daemon.
- **Local-only by default.** The proxy binds `127.0.0.1`. Binding `0.0.0.0`
  exposes an unauthenticated open proxy to your network — avoid it on shared
  or untrusted networks.
- **`vpngate share` is an unauthenticated one-file server.** It exposes the
  profile (with the public `vpn`/`vpn` login embedded) to anyone who can reach
  the URL on your network, for as long as it runs. Use `--once`, `--timeout`,
  or Ctrl-C, and only on a network you trust. The profile itself carries no
  account or private key of yours — every VPNGate relay uses the same shared
  certificate and login.

## Development

```bash
make test          # Python test suite (pytest)
make test-swift    # macOS Swift package build & tests
make smoke         # Gateway HTTP smoke test (/healthz, /sw.js, /metrics, /api/*)
```

The test suites are hermetic: all network access is mocked and no host network
settings are changed.

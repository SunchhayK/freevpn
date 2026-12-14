# Research: Free no-account OpenVPN providers (December 2026 audit)

Goal: find free OpenVPN sources that need no account, no CAPTCHA and no app, and that
FreeVPN can fetch with the Python standard library. Checks below ran on 2026-12-14
from macOS with curl and OpenVPN 2.7.9. Items marked *(audit)* come from the
orchestrator's earlier audit and were not re-run for this note.

## Active providers

| Provider id | Source | Auth | Countries | Status |
|---|---|---|---|---|
| `riseup` | LEAP v3 `https://api.black.riseup.net/3/config/eip-service.json` | client cert | NL, FR, CA, US | Unchanged |
| `coopvpn` | LEAP v5 `https://beta.coopvpn.net/api/5/{service,gateways}` | client cert | US, NL, DE, FR, PL | Fixed: New York gateways were dropped |
| `vpnbook` | `https://www.vpnbook.com/freevpn/openvpn` + `/api/openvpn` | public rotating `vpnbook` login | US, CA, GB, DE, FR | New |
| `vpngate` | `http://www.vpngate.net/api/iphone/` CSV + mirrors | `vpn`/`vpn` | many | 3 new CSV mirrors |
| `vpngate-mirror` | GeorgeXie2333 hourly `servers.json` | `vpn`/`vpn` | many | Unchanged |

### VPNBook OpenVPN (new provider)

- The OpenVPN page returns HTTP 200 to a plain `us-proxy/1.0` User-Agent, with no
  CAPTCHA. It is server-rendered Next.js. The server list is embedded twice: as JSON
  objects in the RSC stream (`self.__next_f.push([1,"..."])`) and as an HTML table.
  - Live JSON: `{"id":"us16","name":"US Server 1","hostname":"us16.vpnbook.com","ipAddress":"147.135.15.16","countryCode":"US","countryName":"United States"}`
  - Live table: `<th scope="row" ...>us16.vpnbook.com</th><td ...>United States</td>`
- On 2026-12-14 the page listed 10 servers: us16, us178, ca149, ca196, uk205, uk68,
  de20, de220, fr200, fr231.
- The password appears three times: in a `<code>` element under the `Password`
  label, as the RSC copy-button value `{"text":"<pw>"}` just before
  `Last updated: Dec 8, 2026`, and in the FAQ (`Username: vpnbook. Password: <pw>.`).
  The FAQ says it changes "every one to two weeks". The provider reads it from the
  page on each list refresh, so the code never hardcodes it.
- Profiles download from
  `https://www.vpnbook.com/api/openvpn?hostname=<host>&protocol=<key>&ip=<ip>`
  (`Content-Type: application/x-openvpn-profile`). Protocol keys on the page:
  `tcp443`, `tcp80`, `udp53`, `udp25000`. Without `ip`, the API writes the hostname
  into `remote`.
- Profile contents: `cipher AES-256-GCM`, `auth SHA256`,
  `data-ciphers AES-256-GCM:AES-128-GCM`, `auth-user-pass`, and inline
  `<ca>`/`<cert>`/`<key>`. The TCP profile pins `dev tun1` and the UDP profile pins
  `dev tun2`. FreeVPN rewrites both to `dev tun`.
- `<ca>`, `<cert>` and `<key>` were byte-identical between uk205 tcp443, uk205
  udp25000 and us16 tcp443. That means FreeVPN can merge VPNBook remotes into one
  failover profile.
- FreeVPN keeps two endpoints per server, `tcp/443` and `udp/25000`. That gives
  20 relays without crowding the latency-probe budget.
- *(audit)* A live OpenVPN 2.7.9 handshake to uk205 completed with
  `Initialization Sequence Completed` using AES-256-GCM/SHA256.
- Integration: VPNBook has a username, so `_server_requires_auth` is True and the
  credentials file is written. Its provider id is not `vpngate`/`vpngate-mirror`, so
  both `vpn_backend.build_profile` and `linux_gateway._build_profile` keep its modern
  ciphers. Neither takes the legacy AES-128-CBC/SHA1 branch.

### CoopVPN New York fix

- On 2026-12-14, `/api/5/gateways` returned six healthy OpenVPN gateways with
  `"location": "New York"` on `135.136.46.6`. The `locations` map in `/api/5/service`
  had only `amsterdam`, `ashburn`, `nuremberg`, `paris` and `warsaw`. The old code
  skipped any gateway with no matching location, so all New York gateways were lost.
- The fix tries, in order:
  1. an exact key match
  2. a case-insensitive match on key, `label` or `display_name`
  3. a fixed table of LEAP city names (New York, Ashburn, Miami, Seattle, Amsterdam,
     Nuremberg, Paris, Montreal, Warsaw)
  4. `geo.normalize_country(location)`, accepted only when the result is a supported
     country. Without that check, a key like `ny` would pass through as the fake
     country `NY`.

### VPNGate CSV mirrors

All three returned HTTP 200 with a `#HostName,...` CSV header on 2026-12-14:

| URL | Bytes | Lines |
|---|---|---|
| `https://raw.githubusercontent.com/AbolDev/vpngate-mirror/main/vpngate.csv` | 1,347,191 | 103 |
| `https://raw.githubusercontent.com/hadi3146/vpngate-mirrors/main/servers.csv` | 889,357 | 69 |
| `https://raw.githubusercontent.com/rainsstory/vpngate-mirror/main/api/iphone/index.html` | 1,280,090 | 98 |

They are tried after `http://` and `https://www.vpngate.net/api/iphone/`, in that
order. `$US_PROXY_VPNGATE_CSV_URLS` still goes first.

## Rejected candidates

| Candidate | Reason | Evidence |
|---|---|---|
| CalyxVPN | API host gone | `api.calyx.net`: curl "Could not resolve host" (2026-12-14). `calyx.net` itself still resolves and returns 302 from Caddy. |
| ipspeed.info | Behind a Cloudflare wall | `https://ipspeed.info/` returns 403, `server: cloudflare` |
| freeopenvpn.org | Behind a Cloudflare wall | 301 redirect, which ends at `ipspeed.info` 403 |
| freevpn4you.net | Behind a Cloudflare wall | 301 redirect, which ends at `ipspeed.info` 403 |
| freevpn.me | Abandoned | Page still loads, but the newest config is `FreeVPN.me-OpenVPN-Bundle-July-2020.zip` |
| VPNBook WireGuard | CAPTCHA | `https://www.vpnbook.com/freevpn/wireguard-vpn` contains Cloudflare Turnstile/captcha markup; only the OpenVPN page is used |
| publicvpnlist.com | Blocked | TLS fails: curl error 60, "unable to get local issuer certificate" (2026-12-14) *(audit: blocked)* |
| Cloudflare WARP | Can't pick a country | *(audit)* Anycast egress, so the exit country is not selectable, and it is WireGuard/MASQUE rather than OpenVPN |

## Caveats

- The VPNBook password rotates. The page is cached for 30 minutes, and a stale copy is
  served if the site is down. Right after a rotation, a cached copy can briefly carry
  the old password, which shows up as `AUTH_FAILED` until the next refresh.
- The `.ovpn` files are cached per `(hostname, protocol)` at mode `0600` because they
  embed VPNBook's shared client key. `cache clear --provider vpnbook` drops only the
  page snapshot. A full `cache clear` also removes these profiles, and they
  download again on the next connect.
- VPNBook runs 10 servers on OVH ranges. They are fine as a fallback pool, but they
  get heavy use.

# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [3.8.0] - 2026-12-21

A bug sweep across all four surfaces, started from a Mac that had sat on "Connecting… / Cancelling…" for three days.

### Fixed

- **macOS app: no more days-long "Connecting…" ([`macos/Sources/FreeVPNCore/CLIExecutor.swift`](macos/Sources/FreeVPNCore/CLIExecutor.swift)).** Every CLI call leaked both of its pipes (a retain cycle between the timeout work item, the process and its termination handler). After a few days the app ran out of file descriptors, `vpn start` came back empty, nothing could move the phase, Cancel's own `vpn stop` failed the same way and the banner read "Still connecting after 291036 s" next to Foundation's "The data couldn't be read because it isn't in the correct format." The executor was rewritten around `pipe()`/`posix_spawn`, dispatch read sources and wall-clock timers: no descriptor growth, a single `finish()` that resumes exactly once, SIGTERM then SIGKILL at the budget, two more seconds of reading when a grandchild holds the pipe, and readable errors (`launchFailed`, `emptyOutput`) when the system refuses to start the tool.
- **macOS app: a failed connect, switch, server change or disconnect always settles the card.** After a failed command the store re-reads the status and, if that fails too, falls back to the last known state; start, rotate, stop and status also run under a store-level deadline. Cancel's stop is bounded and after 10 s of "Cancelling…" the main button becomes **Force Stop**; a new connect waits for an abandoned start instead of erasing its pending cancel. A `vpn status` error is no longer read as the tunnel dropping (which could auto-reconnect over a live tunnel). Durations read "4 min 51 s" / "3 d 8 h", raw system error sentences never reach the popover (Diagnostics keeps them), and the card and target row read **Cancelling…** once Cancel was pressed.
- **macOS app: state machine.** A slow health check can no longer bring a dropped tunnel back as "Connected" (background status reads run one at a time and a read queued before a transition is dropped); refresh mid-connect no longer ends the connect early; auto-reconnect gives up on a relay that keeps dying within a minute of reconnecting instead of looping; History starts a new entry when the tunnel is replaced outside the app and ends sessions at the CLI's `stopped_at`; the offline banner stops promising a reconnect when that setting is off; auto-connect at login waits for the network and Settings says when it is skipped for want of One-Click Connect; speed-test results survive the first exit lookup; overlapping server probes cannot overwrite the list for the current filter and a country no longer vanishes from a provider filter when one feed fails; one odd number (`87.6`, `"443"`) in the CLI's JSON no longer fails a whole response; the traffic meter no longer shows multi-GB spikes on a utun counter reset or source switch; VoiceOver names the target country during a switch; a new launch never hands off to a copy that has already exited; Settings no longer asks macOS for the login-item status on every redraw (it ate ~43 % of main-thread samples).
- **macOS app: OpenVPN alive but between relays.** `vpn status` now reports OpenVPN's own `tunnel_state`; while it is `RECONNECTING`/`WAIT` the card, ring and menu bar read **Reconnecting…** and the CLI reports egress `UNKNOWN` instead of a verified exit copied from disk.
- **CLI: coherent state after a drop.** `vpn status` with nothing running reported the default `US` next to the last relay's Japanese details; it now reports the last tunnel's country. A second `vpn stop` on an already stopped tunnel no longer rewrites `stop_reason: stopped` as `lost`, which made the app auto-reconnect a tunnel the user had stopped (the Dec 17 incident). Non-UTF-8 state files, a pid file from before a reboot (older than `kern.boottime`) and a future-dated `stop.requested` no longer break status, stop or start; provider fetches give up after a hard deadline when no provider answers; `vpn helper install --json` reports a cancelled prompt, an unwritable staging dir and a half-finished install plainly.
- **CLI: one JSON object, always (`us_proxy/json_contract.py`).** Every `vpn … --json` and `doctor --json` run prints exactly one JSON object on stdout, including on tracebacks, Ctrl-C, SIGTERM (which now releases the lock and clears `stop.requested`), argparse and config errors; stray prints go to stderr. Failures carry a stable `error_code` (`start_cancelled`, `busy`, `openvpn_not_found`, `interrupted`, `terminated`, `internal_error`, `config_error`, `invalid_arguments`) and `vpn` exit codes follow `ok`.
- **Gateway: watchdog and connect races.** The watchdog no longer fails over (blacklisting the relay and redialing) on a verdict formed before the user disconnected or a connect finished; connecting with an unknown or removed provider is a `400` that leaves the running tunnel alone instead of stopping it and spinning on "Connecting…" forever, and a stale saved provider falls back to Auto at boot; a failed connect always cleans up after itself; `/api/status?egress=1` no longer holds the lock while the egress probe is slow, so Disconnect is not stuck behind it.
- **Gateway: API and state.** Every error is JSON, including unknown paths and unsupported methods (`501` with `Allow`); malformed fields are `400`s, not `500`s, and `{"enabled": "false"}` no longer arms the kill switch; an unknown `?provider=` is a `502`; `limit` is clamped. `gateway.state` and the gateway secrets are written atomically (temp file, fsync, rename) so a full disk or power cut no longer forgets a Disconnect or corrupts relay and tunnel keys; status and Disconnect keep working when the container briefly cannot fork; `relay_profile_outdated` clears ten minutes after the old profile stops connecting; a crashed `freevpn-relay` no longer leaves the phone looking connected; with a client's 64 Quick Tunnel slots full, splices idle for a minute make room instead of new flows getting `503` (households behind one public IP, phones waking from sleep).
- **Relay.** `407` carries `Proxy-Status: freevpn-relay; error=http_request_denied`; an empty `CONNECT` host is a `400`, not a DNS error.
- **Phone web app (iPhone and Android).** A pairing link no longer locks the token dialog over Phone Setup (the devices tile fetched before the token was stored); tool tiles and the version appear right after unlocking; Android Back closes the open sheet instead of leaving the app and Back from `/install` returns to Phone Setup with the countdown; keyboard focus stays inside open sheets (the page behind is `inert`); the app says when it cannot reach the gateway, including when Connect or Disconnect times out, and only status errors are cleared by a good status; a slow first `/api/status` no longer leaves "Loading regions…" up for good; the top bar and location search stay pinned while scrolling; favorites, the server chevron, the top-bar icons and ✕ get 44 pt touch targets; Android no longer sees iOS-only advice and an iPhone on the FreeVPN profile is no longer told to turn on Hiddify; quick countries ignore a provider filter that has no servers in that country; "1 device".
- **macOS app: review pass.** Force Stop runs one stop at a time, reads **Stopping…** and stays disabled until that stop answers (repeated presses used to launch parallel `vpn stop`s, one of which could take down a tunnel started later); a command that exited just inside its budget while something it started still held its pipe is no longer reported as timed out; a number at the edge of `Int` or a corrupt `connected_at` can no longer crash the app; the traffic meter uses at most 2 s of a gap for its 32-bit wrap check, so a counter reset during sleep is not a phantom 4 GB; with "Reconnect when the network comes back" off, losing the network mid-backoff ends the reconnect loop quietly instead of dialing offline and reporting "Could not reconnect".
- **CLI: review pass.** `openvpn.pid` is checked against the process's start time instead of `kern.boottime` (which macOS moves with every clock step, so a forward NTP step after sleep made the backend lose its own live tunnel); `--json` commands answer in JSON even when a global option with a value (`--profile NAME`) precedes the command; an explicit `--provider` fetch gives up at the same hard deadline as the automatic search.
- **Gateway: review pass.** A failed watchdog or automatic connect can no longer flip a user connect that had just started to idle with an error (each attempt has an owner); unexpected connect failures on the async path the phone uses show the generic message, never raw exception text; relay and tunnel counts move under one lock so a relay restart during a phone connect cannot leave the phone looking connected; concurrent flows from one client at the 64-session cap each claim their own idle session to evict instead of all picking the same one.
- **Phone web app: review pass.** While the region list is still incomplete the app retries only the missing part with a growing backoff instead of reloading everything every 2.5 s; an error while rendering the first load no longer stops status updates; a request or two dropped during a server switch no longer flashes "Can't reach the gateway"; errors and the gateway banner are announced to screen readers while a sheet is open; "taking longer than usual" clears once the connect or disconnect finishes as asked; after reloading with a sheet open the first Back press leaves instead of doing nothing.
- **Tests.** A proxy test matched the origin's random port and failed at random on CI; the gateway race and API test files run every test when executed directly.

### Added

- `scripts/dev_web_harness.py` serves the real phone web app over the test fakes with a control port (`/set`, `/down`, `/up`) to make the simulated gateway slow, failing or unreachable; dev only, not shipped.
- `tunnel_state` in `vpn status --json`, `error_code` on every `vpn` failure.
- `freevpn-relay` reports its open-tunnel count (`active`) with every event and resends it after a lost or failed one, so the gateway's phone-tunnel count corrects itself; older relays and gateways interoperate (the field is optional). Ship the relay and the gateway in the same image.

## [3.7.2] - 2026-12-16

### Added

- **Forced setup update flow and Apple Network Relay profile versioning ([#10](https://github.com/SunchhayK/freevpn/pull/10)).**
  - Apple Network Relay `.mobileconfig` profiles are now `v2` (`X-FreeVPN-Profile-Version: 2`), replacing v1 profiles in place on iOS/macOS via deterministic UUIDs.
  - `freevpn-relay` parses `X-FreeVPN-Profile-Version` (missing = `1`), reports it to `/api/relay/event`, and supports `--min-profile-version` (`FREEVPN_MIN_RELAY_PROFILE_VERSION`) to optionally reject older profiles with `403` + `Proxy-Status: freevpn-relay; error=proxy_configuration_error`.
  - Gateway `/api/status` now exposes `setup_version` (`FREEVPN_SETUP_VERSION`, default `2`), `relay_profile_version`, `relay_profile_outdated`, and `app_version`.
  - The Web UI automatically opens a locked Phone Setup sheet for any user whose stored `freevpn_setup_version` is behind the gateway's `setup_version`, and displays an outdated-profile notice on iOS/macOS if a v1 profile is still connecting.

## [3.7.1] - 2026-12-16

### Fixed

- **Apple Network Relay no longer silently re-enables VPN or triggers the kill switch after Disconnect ([#8](https://github.com/SunchhayK/freevpn/pull/8)).** Explicit disconnects persist `relay_auto_connect_blocked` in `state.json` (inferred from `user_disconnected: true` on older state files) so passive iOS relay `CONNECT` traffic never auto-reconnects or closes `eth0` passthrough behind the user's back; explicit user connects and Phone Setup clear the block, while Quick Tunnel (`/ws`) auto-connect is unchanged.
- **No more 2-minute stale gateway-direct banner ([#8](https://github.com/SunchhayK/freevpn/pull/8)).** Added `phone_direct_active` to gateway status using a 15 s traffic window and 3 s post-disconnect flush grace so tunnels closed by Disconnect's `SIGHUP` do not keep the banner visible for 120 s. Tightened the notice and clarified in Phone Setup that Hiddify provides 1-tap disconnect back to the phone's direct network.
- **Expanded local/captive relay exclusions and relay error logging ([#8](https://github.com/SunchhayK/freevpn/pull/8)).** Added `home`, `corp`, `intranet`, `localnet`, `private`, `connectivitycheck.gstatic.com`, `plex.direct`, `fritz.box`, `router.asus.com`, `tplinkwifi.net`, and `mywifiext.net` to `DEFAULT_EXCLUDED_DOMAINS`. `freevpn-relay` now logs one non-secret line per refused `CONNECT` and per `407` and reduces per-DNS-server dial timeout from 5 s to 3 s.

## [3.7.0] - 2026-12-15

### Added

- **Web UI aligned with the redesigned macOS app ([#3](https://github.com/SunchhayK/freevpn/pull/3)).** Adopted the macOS `FreeVPNPalette` dark (`#0D1117`/`#151B24`/`#1D2532`) and light (`#F2F5F9`/`#FFFFFF`/`#ECF0F6`) tokens, `12px`/`8px` geometry, emerald half-shield header, 44px status-ring hero card with full-width Connect/Disconnect + New Server actions, single quiet live-stats row, `InlineAlert` notices, and macOS-style region picker with latency color thresholds.
- **Disk-backed latency cache & parallel connect primitives ([#2](https://github.com/SunchhayK/freevpn/pull/2), [#6](https://github.com/SunchhayK/freevpn/pull/6)).** Live CLI probes persist to `~/.us-proxy/latency_cache.json` (90s TTL, mode `0600`) so short-lived macOS app calls reuse recent probe results. Added `vpn_providers.resolve_configs_parallel()` and `geo.fast_egress_probe()` (racing `ipinfo.io`, `1.1.1.1`, and `1.0.0.1` over HTTPS).

### Changed

- **Fast connect across Web gateway and macOS app ([#2](https://github.com/SunchhayK/freevpn/pull/2), [#5](https://github.com/SunchhayK/freevpn/pull/5), [#6](https://github.com/SunchhayK/freevpn/pull/6)).**
  - `fetch_all_servers(country=...)` caps slow straggler providers at 2.5s once another provider answers while stragglers finish refreshing disk cache in the background; `DEFAULT_SWR_FACTOR` increased to `3.0`; Riseup cert+CA, CoopVPN service+gateways, and multi-remote lazy `.ovpn` configs fetch in parallel.
  - Linux gateway firewall refreshes dropped from ~37 sequential `iptables`/`ip6tables` subprocesses to 4 commands (`iptables -S`, atomic `iptables-restore --noflush`, `ip6tables -S`, `ip6tables-restore --noflush`), preserving `FREEVPN_HOME_ACCT` counters.
  - Both backends moved relay city lookups off the connect critical path, tightened OpenVPN `connect-timeout` to `5s`, poll tunnel/route readiness at `0.15s`, wait for the tunnel redirect route before firing the first egress check, and cap multi-batch Auto timeouts at `18s`. macOS probes in-tunnel DNS resolvers in parallel and bumps One-Click helper to `v6`.

### Fixed

- **Slow disconnects in both Web gateway and macOS app ([#1](https://github.com/SunchhayK/freevpn/pull/1), [#4](https://github.com/SunchhayK/freevpn/pull/4)).**
  - Web gateway disconnects cancel any in-flight connect/rotate/watchdog via generation check before acquiring `_op_lock` (giving up lock wait after 2s), stop OpenVPN outside `_lock` (50ms polls, 1.5s `SIGKILL`), skip duplicate firewall refreshes, skip spawning `tailscale status` when Tailscale is disabled, and add `AbortController` timeouts + faster initial disconnect polling in the browser.
  - macOS disconnects skip the management socket + 4s respawn sleep when a single privileged batch is needed, check `launchctl print system/com.usproxy.vpn` before respawn polling, poll exits at `0.1s`, combine stop + firewall removal + DNS restore into one helper/admin call, support cooperative connect cancellation via `stop.requested`, and embed the post-stop status snapshot in `vpn stop --json` to eliminate a second Python spawn.
- **Phone network interference after web VPN disconnect & iOS "Unknown server error" on Apple Network Relay ([#1](https://github.com/SunchhayK/freevpn/pull/1)).**
  - `freevpn-relay` tracks active upstream tunnels and closes/resets them immediately on `SIGHUP` (sent by the gateway whenever `tun0` drops or changes), and the gateway closes active `/ws` splices on route changes so phones no longer hang up to 10 minutes on stale `tun0` sockets.
  - `freevpn-relay` emits RFC 9209 `Proxy-Status` headers on all `CONNECT` errors and returns `502` (`destination_ip_unroutable`) instead of `403` for IPv6-only targets, preventing iOS from reporting destination/teardown errors as "Unknown server error".
  - Apple `.mobileconfig` enables `AllowDNSFailover` (iOS/macOS 26+) and excludes `lan`, `home.arpa`, `internal`, `localdomain`, `captive.apple.com`, and `ts.net`. Web UI now clarifies when a phone is still routing direct through the gateway while the VPN is off.

## [3.6.1] - 2026-12-14

Found on the first 3.6.0 deployment, which never served: the container restart-looped.

### Fixed

- **Linux gateway: a fresh container got no firewall rules.** iptables-nft answers `iptables -C INPUT -j FREEVPN_IN` with exit 2 ("Chain does not exist") on first boot, and 3.6.0's fail-closed rule treated anything but 0/1 as "no verdict", so the refresh and the closed fallback both failed. The refresh now checks the chain exists (`-S`) before probing its jump; a missing chain has no jump to find.
- **Linux gateway: an unreadable `/certs` mount crashed bootstrap.** With `CAP_DAC_OVERRIDE` dropped, root cannot even stat files under a `0700` directory owned by another user; `Path.is_file()` raised and the gateway restart-looped. It is reported as `relay_error` with the fix (chown, or `cap_add: [DAC_READ_SEARCH]`, now documented in the example override and README); everything else keeps running.

## [3.6.0] - 2026-12-14

### Security

- **One OpenVPN sanitizer for every launch path (`us_proxy/ovpn_sanitize.py`).** The macOS launcher, the root helper (which embeds the module verbatim, helper `v5`), the Linux gateway and `vpngate export`/`share` all run provider profiles through the same sanitizer. It drops `--`-prefixed, script, plugin and file directives, lines over 240 UTF-8 bytes and non-ASCII directive lines, and keeps only the inline crypto blocks a profile needs. The default macOS launch path previously let a relay-supplied `--up` reach root OpenVPN. Every OpenVPN launch now passes `--script-security 1` *after* `--config` (OpenVPN's last option wins), `route-nopull` with an explicit `redirect-gateway def1`, and pull-filter ignores placed first so a profile cannot override them. Relay `ip`/`hostname` metadata must be an IP literal or a plain DNS name before it is written into a profile.
- **macOS kill switch stays armed across automated reconnects.** Watchdog and rotate reconnects keep the `pf` anchor and the DNS override until the replacement tunnel is verified (the old tunnel's teardown used to leave the Mac unprotected during the gap), and the kept anchor follows the new `utun` when macOS hands the replacement a different one. A restart that fails before re-installing the anchor leaves it armed; one whose own install failed has already replaced the old rules, so it flushes the anchor and reports the Mac unprotected instead of claiming a kill switch that is not there. A crashed tunnel is recorded as lost before the next start so its anchor is refreshed rather than ignored; a cancelled rollback prompt keeps a loaded anchor marked as pending cleanup instead of recording it as off; `vpn start --no-killswitch` against a protected tunnel removes the anchor it says is off. The boot time is recorded next to the anchor, so after a reboot `status` reports the kill switch as unknown (pf is not enabled at boot) rather than "blocked". The management socket is `0600`, "firewall verified loaded" is tracked separately from "cleanup pending", relay hosts over 120 characters are skipped (OpenVPN refuses the line they would produce), and the app prefers the CLI bundled in `Contents/Resources`; `US_PROXY_CLI` and the ancestor walk only apply to developer builds, and the working directory is never searched.
- **Gateway web app authentication.** When bound to a non-loopback address with no `FREEVPN_TOKEN`, the gateway generates a bearer token on first start (`<data_dir>/web_token`, `0600`); `FREEVPN_INSECURE_NO_TOKEN=1` opts out. Tokens are never accepted in URLs: the PWA downloads profiles with the bearer header and saves the file itself, and the `.ovpn` QR carries the per-install profile key (as the Apple relay profile links already did), never the admin token. POST bodies must be JSON with a matching `Origin`; `Host` is checked against `FREEVPN_ALLOWED_HOSTS` (421 otherwise) and `X-Forwarded-For` is honoured only from `FREEVPN_TRUSTED_PROXIES`. `POST /api/token/rotate` and the PWA's **Gateway access** section rotate or forget the token; `gateway-admin --token-file` keeps the token out of `ps`, and the admin client no longer follows redirects with credentials.
- **Gateway web app hardening.** `/ws` counts a phone only once the client's VLESS header carries the gateway's user id (checked by the gateway itself, since sing-box upgrades before it authenticates and answers control frames for anyone), with a 20 s pre-auth deadline, a 5 min idle limit, a global cap of 256 tunnels and 64 per client. Pairing claims are rate limited per forwarded client and charged on failure only. Every response carries a strict `Content-Security-Policy` with `frame-ancestors 'self'`, `X-Frame-Options: SAMEORIGIN`, `nosniff` and `Referrer-Policy: no-referrer`; `/healthz` no longer reports the version; token compares are constant-time over bytes; errors are opaque and secrets never reach the log; relay counters are validated; shortcut links are nonce-bound.
- **Linux gateway firewall fails closed.** Firewall refreshes are one atomic `iptables-restore --noflush` commit per family; if a commit fails the gateway installs a closed ruleset and the watchdog retries. `FREEVPN_IN`/`FREEVPN_IN6` drop new connections arriving on `tun0` and allow only the web port on `wg0`/`tailscale0`; `FREEVPN_OUT` and sing-box reject private, loopback and own-address destinations with a terminal REJECT. The kill switch persists the user's disconnect choice and resumes closed after a container restart; automated connects dial closed; stale pids are verified against `/proc`; the relay gets its own notify secret (`tunnel/relay_notify_key`); an unreadable `/certs` is surfaced instead of silently ignored. Compose drops every capability except `NET_ADMIN`, sets `no-new-privileges` and `pids_limit`, and ships no personal hostnames.
- **Local proxy destination policy and parsing.** Non-loopback clients cannot reach loopback, link-local, private, CGNAT, 6to4, Teredo or `0.0.0.0/8` destinations (`--allow-lan-destinations` re-enables LAN); names are resolved and then vetted so DNS rebinding cannot pivot. Headers are parsed strictly (no bare CR/LF/NUL, token names, exact `Content-Length`, conflicting lengths rejected, chunked bodies decoded). New `--max-connections` (512), `--max-connections-per-peer` (64, remote peers only) and `--idle-timeout` (600 s). `/__us-proxy/*` stats and the PAC require loopback or credentials (`--public-pac`, `--auth-file`). `us-proxy stop` only signals a PID it can prove is its own daemon and fails closed otherwise; the Tor backend matches the exact process name and port; pool entries must be public IPs.
- **Providers and sharing.** The VPNGate list is fetched over HTTPS first; the plaintext mirror is opt-in (`US_PROXY_VPNGATE_ALLOW_HTTP=1`). Network reads are capped. Exports are sanitized and written `0600`. `vpngate share` binds the detected LAN address instead of `0.0.0.0` and serves files under a random token path, comparing paths as bytes. Geo lookups try the TLS endpoint before the plaintext one.
- **Behind a reverse proxy.** The forwarded client address is the right-most `X-Forwarded-For` hop that is not one of the gateway's own trusted proxies (the left-hand part is client-supplied), so the pairing-claim limiter and the per-client `/ws` cap cannot be dodged with a forged header; a flood of made-up keys no longer evicts a locked-out client from the limiter. A configured public name is accepted as `Origin` over plain `http` only when the request itself arrived over plain `http`. Token rotation is serialised and writes through a unique private temp file.
- **Firewall and process identity.** `iptables`/`iptables-restore` wait for the xtables lock (`-w 5`) so another netfilter user in the container cannot turn a `-C` probe into a duplicate jump or a refresh into the closed ruleset. `us-proxy stop` still stops a daemon started by 3.5.0 or older (whose state file records no start time) as long as a proxy answers on the recorded port; `gateway-admin --token-file` no longer refuses every file on Windows, which has no POSIX mode bits.
- **Relay and CI.** The Go relay caps concurrent tunnels (`--max-tunnels`, default 512, answers 503 when full) and applies a rolling 10 min idle deadline to both halves of every tunnel; HTTP `IdleTimeout` is 2 min. GitHub Actions are pinned to commit SHAs.

### Changed

- Reinstalling the macOS helper is required once (`v5`); the app prompts for it.
- `vpngate share` prints a tokenised URL (`http://<lan-ip>:<port>/<token>/<file>`).
- The gateway README documents `FREEVPN_TOKEN`, `FREEVPN_ALLOWED_HOSTS`, `FREEVPN_TRUSTED_PROXIES` and the container hardening.
- `./us-proxy-menu` refreshes the CLI copy inside `macos/build/FreeVPN.app` from the checkout before each launch (release builds run only the bundled CLI and ignore `US_PROXY_CLI`).

## [3.5.1] - 2026-12-14

### Fixed

- **A stop made outside the app no longer triggers auto-reconnect.** `./us-proxy vpn stop` in a terminal, `vpn watch`, or a second copy of the app used to look like a crash to the menu bar app, which reconnected within seconds (observed today, landing in another country). `vpn status --json`, `vpn start --json` and `vpn stop --json` now carry `stop_reason` and `stopped_at`; the app treats `stopped`, `switched` and `rotated` as a deliberate disconnect and only a missing reason (a real crash) or `rollback` as a drop.
- **One connect at a time (macOS).** A second country picked while a start was running queued inside the CLI, erased a pending Cancel and came back refused as "a tunnel to X is already running" with the first tunnel left up. `connect` now ignores requests mid-transition, the location rows go quiet, and every start passes `--switch` so a tunnel the app did not know about is replaced instead of refused.
- **Late status answers cannot flip the state (macOS).** A `vpn status` that began before a connect or stop could land afterwards and put the power button back mid-transition, hide the stuck-switch escape hatch, or classify a rotation as a drop. Answers from before a transition are discarded.
- **The app only runs once.** A second launch with the same bundle id hands over to the running copy and exits.
- **CLI calls time out (macOS).** Each command has a budget (status 30–60 s, stop 240 s, start and rotate 300 s, helper install 300 s); a command past it is terminated and reported in plain words instead of leaving the app in Connecting… forever. The pipe-reader race on an instantly exiting command is fixed. A fresh connect that runs past 45 s shows **Taking longer than usual** with **Stop Now**.
- **No machine-specific path in the app.** The `us-proxy` launcher is found through `US_PROXY_CLI`, a saved path, the bundle, the folders above it and the usual checkout locations; when nothing is found the card says what to do and the location list offers **Try Again** instead of loading forever.
- **Errors in plain words (macOS).** OpenVPN missing, a cancelled password prompt, no servers, a busy tunnel, no internet, a wrong-country exit, timeouts and Python tracebacks each map to one actionable sentence; background polls no longer paint a red alert or bring back a dismissed one.
- **Quitting is honest (macOS).** Quit mid-connect asks first; **Disconnect & Quit** force-stops a switch in progress and only quits once the tunnel is really down, otherwise it stays open with the error.
- **Protected means protected (macOS).** After wake or a network change the app checks the exit country; a definite wrong answer rotates to another server. The kill switch blocking with no tunnel gets its own menu bar glyph (`exclamationmark.shield`), the card reads **Internet blocked**, and the reconnect-failed notification says so too; clicking any notification opens the popover.
- **No unattended password dialogs (macOS).** Auto-connect at login and auto-reconnect run only with the One-Click helper installed; otherwise the card explains **VPN dropped. Set up One-Click Connect (your password once) so FreeVPN can reconnect by itself** with a **Set Up…** button.
- **`ok` means the tunnel is up (CLI).** A verified tunnel that skipped an unusable relay returned `ok: false` and exit 1 with the note in `error`; the note is now a separate `warning` and a refused other-country start carries `error_code: other_tunnel_running`. A reconnect after a crash keeps the leftover kill switch recorded if the attempt fails and restores the user's original DNS, not the dead tunnel's, on the next stop; a rollback records `stop_reason: rollback`.
- **Phone web app after the token lockdown.** The locked token dialog now explains how to get in (open FreeVPN on a computer, **Set up phone**, scan the QR; ask for a new pairing QR if the phone was paired before) in every language. The master token no longer appears in any URL or on-screen QR: the OpenVPN profile uses the per-gateway profile key and config downloads fetch with the Bearer header and save a file. The install page drops the profile key from the address bar (kept in session storage for **Download again**) and checks the profile before saying it was sent. README notes that a paired phone holds the full token.

### Changed

- **macOS popover, two critique rounds later:** with the kill switch holding traffic and no tunnel up the card reads **Internet blocked** with an amber lock instead of "Not protected"; a failed connect offers **Retry 🇯🇵 Japan** rather than a bare Connect; a switch stuck past 20 s turns the main button into **Disconnect**; the search field, provider menu, section headers and rows dim together whenever the list cannot be used (connecting, switching, offline, no locations) and cached latencies hide while offline; city subtitles never truncate (**Ashburn +3**); the missing-CLI error cannot be dismissed and says what to do; alerts fit without clipping; History rows name how each session ended with "1h 30m" durations and separators; provider latencies line up; Settings captions sit inside their toggle rows; the auto-reconnect countdown lives in the card subtitle instead of a second banner; Diagnostics counts failures and warnings together, names the **One-Click Connect helper** check, and gains **Copy Report**.
- **macOS wording and access:** the kill switch toggle is **Kill switch** with its rule as the caption; the rotate button beside Disconnect is labelled **New Server** and hides while offline; tinted alerts put their button under the message instead of beside it; the country the Connect button will use carries a quiet fill in the list; the provider menu's **Any** bolt is neutral rather than green; a Diagnostics crash shows a readable sentence with the traceback under **Technical details**; while auto-reconnect counts down the card reads **Reconnecting…** with an **Internet blocked** badge, and after it gives up the failure and **Restore Network** share one banner so the country list stays in view; the missing-tool alert carries **Check Again** itself and the dead search bar goes away; the dropped-VPN banner offers **Set Up…** and says the password is asked once; History logs a rotation as **New server**; a permission-denied crash in Diagnostics names the path instead of the Python error; Settings › Connection gains a **One-Click Connect** row with its state and **Set Up…** / **Update…** / **Remove**, and the Diagnostics helper check offers the same button (other checks now show the CLI's hint under their detail); a switch shows a locked **Disconnect** from the start rather than "One moment…"; Disconnect and New Server share the row equally; History and Diagnostics sit inside the same margin as the other panes; Settings › Connection leads with **Protection** (the kill switch), then Auto-Reconnect and One-Click Connect, with Notifications last; the version is the Menu Bar footer of › General and the read-only network Status row is gone (the popover and Diagnostics show it); "One-Click helper" is **One-Click Connect**; the Diagnostics tab stays visible with the error and **Run Again** unless the CLI lacks `doctor`; VoiceOver labels on the menu bar item ("FreeVPN, Connected to United States"), the main button (no flag emoji), the More menu and the banner. New previews: `connecting-stuck`, `dropped-without-helper`, `killswitch-blocked`, `reconnect-failed`, `reconnecting`, `error`, `cli-missing`, `diagnostics-failed`.

## [3.5.0] - 2026-12-14

### Changed

- **macOS menu bar popover, rebuilt around one question (`macos/Sources/FreeVPNCore/`):** the popover is now a header, one status card and the location list. The status card answers "am I protected?" with a 44pt state ring, a plain-language title (Protected, Not protected, Connecting…, Switching…, No internet), the exit city and provider, and a kill-switch label that only appears when `pf` is active. One full-width button names what it does: **Connect to 🇺🇸 United States**, **Disconnect**, **Cancel** (a fresh connect), **Stop Reconnecting** (auto-reconnect pending) or a quiet **One moment…** while switching. Live ↓/↑ speeds and the click-to-copy VPN IP share one line; the speed test result shows inline and is dropped whenever the tunnel changes. Speed test, refresh, history, settings, One-Click Connect, session time, version and Quit moved into a single **⋯** menu. The footer, telemetry card and sparkline are gone.
- **Location list:** the search field and a **Provider: Any** menu share one row (the menu both filters the list and pins routing). Rows show flag, country, cities (two at most), latency in grey unless over 200 ms, an always-present favorite star and a details chevron; hovering a row shows **Connect**; right-click adds or removes a favorite. Favorites appear once. The connected row reads **Connected**, **Switching…**, **Leaving…** or **Connected · offline** in emerald or amber to match the status card, and the target row reads **Connecting…**. Expanding a country scrolls it into view and lists **Any provider** (fastest now) plus each provider and server.
- **Honest transitions:** a country switch is not cancellable (the old tunnel is already being replaced) and says whether traffic is **blocked** (kill switch on) or **briefly exposed** (off); after 20 s it offers **Disconnect**. Cancelling a fresh connect or an auto-reconnect attempt tears the tunnel down silently: no "Connected" notification, no history entry, no auto-reconnect. Wi-Fi dropping while the tunnel is up turns the card amber (**No internet · Tunnel up · waiting for network**) and hides stale stats. The reconnect banner names the country.
- **Accessibility and polish:** every small control is at least 24pt; all text passes WCAG AA in both themes (new light emerald `#047857`, amber `#A8480A`, cyan `#0369A1`, muted `#556275`; dark muted `#8593A8`, secondary `#A8B3C4`); an amber spinner arc replaces the grey system spinner and stops under Reduce Motion; VoiceOver labels on the menu, star, chevron, IP and dismiss controls; the One-Click prompt names the feature and its dismissal persists. Menus use `.menuStyle(.button)` so their custom labels render (the borderless style drew bare glyphs).
- **Previews render through `NSHostingView`** so menus, spinners and scrolling draw as the real app does. New states: `switching-dark/light`, `switching-exposed-dark`, `switching-stuck-dark`, `offline-connected-dark/light`.

## [3.4.1] - 2026-12-14

### Changed

- Integrated the `v3.3.1` `/install` no-app relay profile page into the `v3.4.0` decluttered Phone & Web PWA and macOS menu bar UI.

## [3.4.0] - 2026-12-14

### Changed

- **Decluttered Phone & Web PWA (`us_proxy/web_ui/`):**
  - Streamlined the topbar to a single row fitting down to 360px with zero horizontal overflow, placing status cleanly under the brand mark.
  - Simplified the hero card to show country, monochrome-pin city/area, a single click-to-copy IP/provider/verified/rotate meta line (eliminating duplicate IPs, repeated Protected indicators, and verbose verification banners when verified), and edge-to-edge 44px-target quick-switch pills.
  - Replaced nested country cards and per-row rainbow provider pills with a single hairline-divided grouped list, crisp 2-line rows (`city · provider`), and a unified single-row search + provider filter + ping toolbar; moved full provider routing cards (with colored dot indicators) and city-labeled servers into the expanded drawer.
  - Refined `Details & tools`, slimmer bottom bar (with keyboard-accessible Kill Switch toggle), modal sheets (drag handle and 44px controls), and both dark and light palettes.
- **Decluttered native macOS menu bar app (`macos/Sources/FreeVPNCore/`):**
  - Hid the telemetry card while disconnected (revealing 5–6 countries at a glance) and collapsed connected telemetry into a single expandable 32pt live strip (`down / up / ping`) that opens on click for the sparkline, session totals, `pf`, DNS, relay host, and Speed Test.
  - Streamlined the hero card (moving uptime into the connected meta strip, removing noisy `EXIT` badges and raw hostnames from primary view), replaced the clipped horizontal provider pill strip with a native `Menu` dropdown beside search, simplified country rows to hairline-divided 2-line entries, and cleaned up the header, footer, History, and Diagnostics views.

## [3.3.1] - 2026-12-14

### Changed

- **Install page for the no-app profile (`us_proxy/web_ui/install.html`, `static/install.js`):** **Install FreeVPN Profile (No App)** and **Use on this Mac (No App)** now open `/install`, a full FreeVPN page with a status card, four numbered steps, the 8-minute countdown, **Back to FreeVPN** and **Download again**. The profile downloads in a hidden frame, so the page stays on screen behind iOS's **Allow** and **Profile Downloaded** prompts instead of leaving a blank page. When you return from Settings, the page goes back to Phone Setup, which picks up the countdown and checks this device's IP. The page only accepts same-origin `/api/relay/apple.mobileconfig` links.

## [3.3.0] - 2026-12-14

### Added

- **VPNBook OpenVPN provider & provider resilience (`us_proxy/vpn_providers.py`, `us_proxy/vpngate.py`, `.research/vpn-providers-2026.md`):**
  - Added `vpnbook` (`VpnBookProvider`), parsing VPNBook's CAPTCHA-free OpenVPN page and rotating plain-text credentials to expose 20 modern `AES-256-GCM` / `SHA256` relays (`tcp/443`, `udp/25000`) across `US`, `CA`, `GB`, `DE`, and `FR` (adding dedicated UK coverage).
  - Added three live GitHub VPNGate CSV mirrors to `VPNGATE_CSV_MIRRORS` for failover when `vpngate.net` is unreachable.
- **Home Server exit mode for Cambodia (`KH`) (`us_proxy/geo.py`, `us_proxy/linux_gateway.py`, `us_proxy/commands/gateway_admin.py`, `us_proxy/web_ui`):**
  - Added Cambodia (`KH`, `Asia-Pacific`) with `cambodia`, `khm`, `kampuchea`, and `phnom penh` aliases.
  - Added first-class gateway-level `home` exit mode that auto-detects the host's public IP/country/city/region (overridable via `FREEVPN_HOME_ENABLE`, `FREEVPN_HOME_COUNTRY`, `FREEVPN_HOME_CITY`, `FREEVPN_HOME_REGION`), routes WireGuard, Quick Tunnel, and Apple Network Relay clients directly out `eth0` with persistent `FREEVPN_HOME_ACCT` byte accounting, and integrates cleanly with watchdog, diagnostics, session history, and the Phone PWA quick-country bar.
  - Added `us-proxy gateway-admin status`, `connect`, and `disconnect` for remote gateway control from macOS/Linux/Windows terminals.
- **City and area visibility everywhere (`us_proxy/geo.py`, `us_proxy/vpn_providers.py`, `us_proxy/linux_gateway.py`, `us_proxy/vpn_backend.py`, `us_proxy/cli.py`, `us_proxy/web_ui/`, `macos/`):**
  - Added disk-cached, batched relay city/region lookups (`ip-api.com/batch`, 14-day cache, offline backoff, `US_PROXY_NO_REMOTE_GEO` offline switch) while keeping provider-supplied cities authoritative.
  - Surfaced city and region/area before connecting (country rows, server lists, search), while connecting (relay city), once connected (verified exit vs. relay indicator), and in session history across CLI, gateway API, Phone PWA (`places.js` + i18n for `en`/`es`/`km`/`zh`), and native macOS `FreeVPN.app`.

### Fixed

- **CoopVPN New York gateways (`us_proxy/vpn_providers.py`):** resolved gateway locations missing from `/api/5/service` (including New York on `135.136.46.6`) via case-insensitive lookup, a LEAP city fallback table, and a supported-country fallback, restoring 6 working US endpoints.

## [3.2.2] - 2026-12-14

### Fixed

- **iOS 27 profile install step (`us_proxy/web_ui`):** removed the **Open Settings** button from the no-app relay setup. iOS 27 Safari refuses its `App-prefs:` link and shows "failed to open settings". Step 2 now lists the steps instead (tap **Allow** then **Close**, open the Settings app, tap **Profile Downloaded**, then **Install**) and highlights them after the download. The macOS **Open System Settings** button is unchanged.

## [3.2.1] - 2026-12-14

### Changed

- **Profile install hand-off to Settings (`us_proxy/web_ui`):** after **Install FreeVPN Profile (No App)** downloads the profile, Phone Setup promotes an **Open Settings** button (`App-prefs:` link; Safari asks "Open this page in Settings?" and opens Settings at the top, where iOS lists **Profile Downloaded**), shows a live countdown for iOS's 8-minute pending-profile limit, and offers **Download the profile again** once it expires. macOS gets an **Open System Settings** button (`x-apple.systempreferences:`) for the Profiles pane.

## [3.2.0] - 2026-12-13

### Added

- **Zero-app Apple Network Relay for iPhone and Mac (`relay/`, `us_proxy/mobileconfig.py`):**
  - Bundled `freevpn-relay` (Go stdlib-only HTTP/2 + HTTP/1.1 `CONNECT` TLS server, built in `Dockerfile`) with per-request constant-time auth (`X-FreeVPN-Relay-Key` or `Proxy-Authorization: Basic`), `SO_MARK 0x100` outbound socket + DNS pinning to `tun0` under the existing kill switch, private/loopback/CGNAT SSRF blocking, automatic TLS cert hot-reload, and loopback activity reporting (`POST /api/relay/event`) that triggers `auto_connect_on_client`.
  - Added deterministic-UUID Apple `com.apple.relay.managed` `.mobileconfig` generation (`GET /api/relay/apple.mobileconfig`) and status (`GET /api/relay/config`), configured via `FREEVPN_RELAY_HOST` / `FREEVPN_RELAY_*` and compatible with Tailscale Funnel `--tcp=443` behind CGNAT with no VPS.
  - Updated Phone Setup UI so iPhone/iPad shows **Install FreeVPN Profile (No App)** first when enabled (keeping Hiddify right below as a fallback) and macOS shows **Use on this Mac (No App)** alongside the phone pairing QR.

## [3.1.1] - 2026-12-13

### Fixed

- **Verified phone-side green VPN indicator (`us_proxy/web_ui/static/verify.js`, `app.js`):** the Phone PWA no longer turns green based on stale gateway tunnel timers or LAN blind spots. Instead, the browser verifies this device's live public egress IP via CORS-enabled IPv4 echo services (`ipv4.icanhazip.com`, `api4.ipify.org`, `ifconfig.me/ip`) and only turns green ("Protected · Verified IP") when this device's IP matches the gateway VPN IP (or `/api/status` arrived directly from it). Mismatches immediately show amber ("Not on VPN") with both IPs, check failures show red ("Check failed") with Re-check and Rotate buttons, and Phone Setup only celebrates once this device is verified.
- Fixed light-theme readability of the inline device notice banner.

## [3.1.0] - 2026-12-13

### Added

- **Auto-connect on phone arrival (`auto_connect_on_client`, default on):** opening a Quick Tunnel stream from a phone after 120s of quiet automatically connects the gateway VPN in the last-used country on a background thread (with a 60s cooldown after an explicit Disconnect, or 30 minutes if a phone was connected at disconnect time). Toggleable via Settings → Schedule, `POST /api/schedule`, and `us-proxy gateway-admin schedule set --phone-auto-connect on|off`.
- **Zero-typing magic pairing:** added short-lived, single-use pairing codes (`POST /api/pair`, unauthenticated `POST /api/pair/claim`, `/setup` entry route, and `us-proxy gateway-admin pair`) plus `POST /api/phone/prepare` to warm up the gateway VPN during phone import.
- **OS-aware 2-step Phone Setup & Focus Home Screen:** the Phone PWA detects iOS, Android, and Desktop, displays a scannable pairing QR on desktop or a single recommended 1-tap Hiddify import with a live connected banner on phones, moves Direct OpenVPN/WireGuard/Tailscale under **Other methods**, puts a 72px power toggle and 1-tap country pills above the fold, and collapses **Details & tools** by default on mobile screens.
- **1-tap PWA & Shortcuts actions:** added home-screen `shortcuts` to `manifest.json` (`Toggle VPN`, `Connect US`, `Rotate Server`, `Phone Setup`), `?action=` launch handling, and copyable shortcut URLs in Settings.

## [3.0.1] - 2026-12-13

### Added

- **Production version visibility:** the Phone PWA now displays a live clickable `v3.0.1` badge in the main bottom bar (loaded on startup from `/api/version` or `/healthz`, alongside the Settings footer), and the macOS menu bar app now displays `FreeVPN v3.0.1` (plus `Helper v4` when installed) in the popover footer and in Settings → General → About.
- `macos/build-app.sh` now injects `CFBundleShortVersionString` dynamically from `us_proxy/__init__.py` and `CFBundleVersion` from the git commit count instead of a hardcoded version.

## [3.0.0] - 2026-12-13

### Added

- **SOCKS5, split-tunnel routing, Basic auth, PAC & live stats (`us_proxy/server.py`, `routing.py`, `proxy_stats.py`, `commands/route_cmd.py`):**
  - `us-proxy start` now accepts `--socks-port PORT`, `--rules FILE`, and `--auth USER:PASS` (or `US_PROXY_AUTH`).
  - Domain/wildcard/CIDR/IP/port split-tunnel rules (`direct`, `proxy`, `block`) with built-in private/loopback bypass, PAC generation (`route pac`, `/pac`), and live traffic counters (`proxy-stats`, `/stats`).
  - Self-loop detection for loopback and wildcard bind addresses (`0.0.0.0`, `[::]`), plus persistent proxy pool cache and exponential backoff (`pool.py`).
  - Multi-provider geolocation consensus (`geo.get_geo_consensus`, `geo-check`) with ASN parsing and agreement scoring.
- **Provider resilience & relay reputation (`us_proxy/provider_cache.py`, `scoring.py`, `commands/reputation_cmd.py`, `web_routes/reputation_ext.py`):**
  - Conditional HTTP fetching (ETag / `Last-Modified` / 304), stale-while-revalidate disk cache, transient retries with jittered backoff, and per-provider circuit breakers.
  - Persistent Beta-Bernoulli relay reputation store with time decay (`reputation list|show|forget`, `cache status|clear`, `/api/reputation`, `/api/cache`) integrated into latency ranking.
- **Diagnostics, leak testing, metrics & structured logging (`us_proxy/diagnostics.py`, `leaktest.py`, `metrics.py`, `log.py`, `commands/doctor_cmd.py`, `web_routes/observability.py`):**
  - `us-proxy doctor [--json] [--offline] [--strict]`, `us-proxy leaktest [--country CC] [--json]`, and `us-proxy metrics [--format prometheus|json]`.
  - Gateway endpoints `/healthz` (unauthenticated), `/metrics` (Prometheus 0.0.4), `/api/diagnostics`, `/api/leaktest`, `/api/metrics`, and `/api/version`.
  - Structured text/JSON logging with `NO_COLOR`/`FORCE_COLOR` support and `-v`/`-q`/`--log-level`/`--log-format` global flags.
- **TOML configuration, named profiles & shell completions (`us_proxy/config.py`, `commands/config_cmd.py`, `profile_cmd.py`, `completion_cmd.py`):**
  - Layered settings (`CLI > US_PROXY_* env > --profile > default_profile > config.toml > defaults`) with did-you-mean CLI suggestions.
  - `us-proxy config path|init|show|get|set|unset|edit`, `us-proxy profile list|show|create|delete|use`, and `us-proxy completion bash|zsh|fish`.
- **macOS VPN session history, favorites & watchdog (`us_proxy/session_log.py`, `commands/vpn_ext.py`):**
  - Per-session history and ordered favorites persisted atomically with `flock`, plus `vpn-history`, `vpn-favorites`, and `vpn-watch` auto-reconnect watchdog.
  - Thread-safe and cross-process lifecycle locking on `VpnBackend`.
- **Multi-device Linux gateway, schedules, history & admin CLI (`us_proxy/gateway_store.py`, `linux_gateway.py`, `web_routes/gateway_ext.py`, `commands/gateway_admin.py`):**
  - Multi-peer WireGuard device management (`list`, `add`, `rename`, `remove`, per-device QR/`.conf` download), session history, 30-day daily usage tracking, server-synced favorites, and auto-rotate / auto-connect / quiet-hours scheduler.
  - `us-proxy gateway-admin` remote CLI over the gateway HTTP API (writing `.conf` files with mode `0600`).
- **Phone PWA overhaul (`us_proxy/web_ui/`):**
  - Dark & high-contrast light themes (`theme.js`), multi-language i18n (`i18n.js`), root-scoped app-shell service worker (`/sw.js`) with offline banner, interactive sheets (`sheets.js`) for Devices, History & 30-day Usage chart, Diagnostics & Leak Test, Settings, and Keyboard Shortcuts (`c`, `r`, `/`, `?`, `Esc`).
- **macOS SwiftUI menu bar app expansion (`macos/Sources/FreeVPNCore/`, `FreeVPNMenu/`):**
  - Wired `AppController` into `FreeVPNEntrypoint.swift` with Preferences window (General, Connection, Shortcut, History, Diagnostics tabs), global hotkey recorder, native macOS notifications, `NWPathMonitor` offline banner & auto-reconnect with exponential backoff, launch-at-login helper, and 100 XCTest unit tests.
- **Packaging, CI & Developer Experience:**
  - Added `pyproject.toml`, `Makefile`, `.editorconfig`, `.dockerignore`, `docker-compose.override.example.yml`, `.github/workflows/ci.yml`, `scripts/smoke.sh`, and Docker `HEALTHCHECK` + OCI labels.
  - Modular extension registries (`us_proxy/commands/`, `us_proxy/web_routes/`) so new CLI commands and gateway API routes register cleanly without editing core routers.

### Security

- **Privileged helper v4 (`us_proxy/privileged_helper.py`):** tightened `sanitize_ovpn_config` to block `--`-prefixed dangerous directives (e.g. `--up`), lines exceeding 256 bytes, `http-proxy` credential-file arguments, inline block tag escapes, and restored symlink checks on PID/log/socket files.
- Validated WireGuard endpoint overrides in `LinuxVpnGateway` against config-injection newlines and fixed IPv6 `[host]:port` double-port formatting.

### Fixed

- Single-connection management-socket stop in `VpnBackend` (`status` + `signal SIGTERM` + `quit`) avoids `ECONNREFUSED` on single-client OpenVPN management sockets and keeps prompt-free stops working.
- Fixed whitespace normalization in WireGuard device renaming and `tun0` counter-reset baseline handling in gateway session byte tracking.
- Fixed unbracketed IPv6 host parsing and empty-host `CONNECT` handling in `server.py`.
- Fixed `HeaderView.swift` text wrapping in the macOS popover header when connected with the session timer visible.

## [2.7.0] - 2026-12-06

### Added

- **Latency probing (`us_proxy/latency.py`)**, standard library only, shared by the Linux gateway, the macOS backend and the CLI. TCP relays are timed with a plain connect and UDP relays with one 14-byte OpenVPN `P_CONTROL_HARD_RESET_CLIENT_V2` round trip. UDP relays protected by `tls-auth`/`tls-crypt` are reported as unprobeable rather than down. Up to 4 relays per provider are probed in parallel and results are cached for 90 s.
- **Auto lowest-latency routing.** In Auto mode (no provider, `all` or `auto`), connecting to a country probes every provider there and dials the lowest-RTT relay first, whether it is RiseupVPN, CoopVPN or VPNGate. Each attempt goes to a different provider, so every provider in the country gets a turn before the connect fails. On the gateway, probes are bound to `eth0`, so an active `tun0` never skews the numbers.
- **Per-country provider picker.** `vpn countries --json` and `GET /api/countries` now return `provider_details` (servers, best/measured ping, reachability per provider, fastest first), `best_provider` and `latency_measured`. `vpn list --probe` and `GET /api/servers?probe=1` return a `providers` summary, and every server carries `measured_ping_ms` and `reachable`.
- `POST /api/probe` re-measures one country (`{"country": "US"}`, forced by default) or sweeps up to 12 countries with one relay per provider (`{"countries": [...]}`). The CLI equivalent is `vpn countries --probe`.
- Phone PWA: an **⚡ Auto (All)** filter pill and a **Ping** button next to search. Country rows show color-coded latency badges, with provider tags ordered fastest first. The country drawer adds a **Choose provider** row: **⚡ Auto (Fastest)** or any single provider with its RTT, plus **Re-ping**. The hero badge reads **⚡ Auto · CoopVPN**, or shows the pinned provider with a one-tap switch back to Auto.
- macOS app: an **Auto** filter pill, a **Provider Routing** section (Auto or per-provider pills with live ping, plus a re-probe button) in each country drawer, servers sorted by measured latency, and an **Auto · Provider** hero badge with an **Auto** switch-back button when pinned.
- `--provider auto` is accepted as an alias for `all` by `vpn start`, `vpn rotate`, `vpn list` and `vpn countries`.

### Changed

- **Cross-provider rotation.** In Auto mode, Rotate now moves to the next fastest *provider* in the country and wraps around once every provider has been used (gateway `rotate()`, `vpn rotate --json` and the macOS app). A pinned provider still rotates between its own relays. The gateway used to rotate inside whichever provider Auto had landed on, and the macOS app passed that provider to `vpn rotate`.
- With the passwordless helper installed, `vpn start` in Auto mode rolls back a provider whose relay fails the egress check and tries the next fastest provider without another prompt. With an interactive admin prompt, only the fastest batch is tried.
- Status output (gateway, `vpn status`/`start`/`rotate --json`) now includes `requested_provider`, `auto_provider` and `measured_ping_ms`, and `ping_ms` reports the measured RTT when one is available. The gateway remembers the requested mode across restarts.
- The macOS hero shows **Auto (Fastest)** instead of guessing a provider when disconnected in Auto mode.

## [2.6.1] - 2026-12-06

### Fixed

- Fixed `hiddify://import/` and `streisand://import/` deep links by passing the unencoded `https://.../api/tunnel/sub?key=...` subscription URL instead of a percent-encoded `vless://` URI, preventing `No host specified in URI` errors when opening links on iOS and Android.

## [2.6.0] - 2026-12-06

### Added

- **Quick Tunnel (no Tailscale needed):** the gateway image now bundles `sing-box` v1.12 (`Dockerfile`), and `LinuxVpnGateway` runs a localhost VLESS-over-WebSocket server whose outbound sockets carry `fwmark 0x100`. `web_app` splices `GET /ws` WebSocket upgrades into it on the existing port `8787`, so iPhone and Android phones connect from 4G/5G or any Wi-Fi (including through Cloudflare Tunnel) with Hiddify, Streisand, sing-box or v2rayNG. There are no new ports.
- New endpoints: `GET /api/tunnel/config` (vless:// link, one-tap Hiddify/Streisand/sing-box deep links, QR), `GET /api/tunnel/singbox.json` and `GET /api/tunnel/sub` (accept a per-gateway `?key=` profile key so phone apps can import and refresh them), and `GET /api/ovpn/profile` (a direct OpenVPN profile that skips the home server).
- **Direct OpenVPN** export for OpenVPN Connect. Auto mode prefers the cert-only Riseup/CoopVPN servers, so the phone never asks for a login, and merges up to 6 same-CA `remote` lines for failover. VPNGate profiles use a bare `auth-user-pass` with the public `vpn`/`vpn` login, because OpenVPN 3 rejects an inline `<auth-user-pass>` block.
- `connect_async()` / `rotate_async()`, used when `/api/connect` and `/api/rotate` get `"async": true`, plus a background watchdog. It restarts `sing-box` if it exits. If OpenVPN dies, `tun0` disappears, or the tunnel stops passing traffic, it blacklists the relay and reconnects in the same country (up to 3 times) while keeping the kill switch armed.
- Optional `FREEVPN_PUBLIC_URL` and `FREEVPN_ENABLE_TAILSCALE` settings in `docker-compose.yml`.

### Changed

- Tailscale is now opt-in. `tailscaled` starts at boot only with `FREEVPN_ENABLE_TAILSCALE=1` or when an earlier login left state behind. Starting it from the UI still works.
- Relay selection: Auto mode tries Riseup/CoopVPN before volunteer VPNGate relays, keeps blacklisted relays last, spreads the 3 attempts across providers and fresh relays, and checks TCP relays with a 1.5 s connect before handing them to OpenVPN.
- The phone PWA has been rebuilt for iPhone and Android: a "Connect your phone (no Tailscale)" banner, a Phone Setup sheet with **Quick Tunnel / Direct OpenVPN / WireGuard** tabs, and Tailscale moved into a collapsed "Legacy" section. Connect and rotate are async with 1 s polling, polling pauses while the app is in the background, a token unlock prompt appears on `401`, and dynamic strings are HTML-escaped.

### Security

- Kill switch for Quick Tunnel: new `FREEVPN_OUT` / `FREEVPN_OUT6` `OUTPUT` chains let marked traffic out only through `lo`/`tun0` (or `eth0` while the VPN is intentionally off), reject it while switching or after a crash, and always reject marked IPv6. An `ip rule` at priority `85` pins `fwmark 0x100/0x100` to the main table.

### Fixed

- The amber **Not on VPN** warning no longer appears for Quick Tunnel and WireGuard phones. The status response now includes `phone_tunnel_active`, because those phones reach the PWA outside the tunnel on purpose.

## [2.5.4] - 2026-11-25

### Fixed

- Added real-time per-device VPN detection in `us_proxy/web_app.py` (`CF-Connecting-IP` / `X-Forwarded-For` vs active OpenVPN egress IP) so the web app shows an amber **Not on VPN** state with your actual IP whenever the gateway is connected but your iPhone/browser is not routed through the Tailscale Exit Node.
- Verified real `tun0` existence and transition flags (`connecting`, `disconnecting`) inside `LinuxVpnGateway.status()` so the gateway never reports `running: true` before egress is verified or after `tun0` drops.
- Split UI `state.action` (`connecting` vs `disconnecting`) in `us_proxy/web_ui/app.js` so tapping Disconnect shows **Disconnecting...** / **Stopping VPN tunnel...** instead of **Connecting...** until OpenVPN finishes shutting down.

## [2.5.3] - 2026-11-25

### Fixed

- Synced `selectedCountry` in `us_proxy/web_ui/app.js` with the active server's country while connected so disconnecting keeps the hero card on the country you just disconnected from instead of snapping back to an older `localStorage` selection.

## [2.5.2] - 2026-11-25

### Fixed

- Fixed Tailscale Exit Node DNS leaks through Docker's host resolver (`127.0.0.11`): `LinuxVpnGateway.bootstrap()` now writes public resolvers (`1.1.1.1`, `9.9.9.9`) directly to `/etc/resolv.conf` before starting `tailscaled`, and adds `ip rule` priority `80`/`81` (`ipproto udp|tcp dport 53 table main`) ahead of Tailscale's `fwmark` bypass rule (`90`) so Exit Node DNS lookups route through `tun0` while VPN is active.
- Hardened IPv6 forwarding (`ip6tables -P FORWARD DROP` + `REJECT --reject-with icmp6-adm-prohibited` for `wg0` and `tailscale0`) to prevent IPv6 leaks and eliminate iOS Happy-Eyeballs IPv6 timeout stalls.
- Tightened OpenVPN keepalive/MTU (`ping 5`, `ping-restart 20`, `mssfix 1360`) for faster recovery when a free relay drops and cleaner encapsulation over CGNAT.
- Fixed disconnect throwing `Load failed` on iPhone when using `freevpn-gateway` as Exit Node via Cloudflare Tunnel: added asynchronous `disconnect_async()` (flushes HTTP `200 OK` before tearing down `tun0`) and upgraded `app.js` `reconcileStatus()` to retry across brief Tailscale link rebinds and clear transient network errors once the target state is reached.

## [2.5.1] - 2026-11-25

### Fixed

- Enabled `net.ipv6.conf.all.forwarding=1` and set container `hostname: freevpn-gateway` in `docker-compose.yml` so Tailscale Exit Node runs with zero IP-forwarding health warnings and reports `freevpn-gateway` as its hostname before login.

## [2.5.0] - 2026-11-25

### Added

- Built-in **Tailscale Exit Node** support inside the `freevpn-gateway` Docker container (`Dockerfile` copies official `tailscale`/`tailscaled`, `docker-compose.yml` configures `1.1.1.1`/`9.9.9.9` DNS, and `us_proxy/linux_gateway.py` starts `tailscaled` with persisted state under `/data/tailscale/`, pins Tailscale outer traffic `fwmark 0x80000/0x80000` to `eth0` table `100`, and routes `tailscale0` client traffic through `tun0` with Kill Switch protection).
- Tailscale API endpoints (`GET /api/tailscale/status`, `POST /api/tailscale/up`, `POST /api/tailscale/logout`) and a tabbed **iPhone Setup** modal in `us_proxy/web_ui/` featuring **Tailscale (Anywhere / CGNAT)** one-tap login alongside **WireGuard (Home Wi-Fi)**.

## [2.4.2] - 2026-11-25

### Fixed

- Defaulted iPhone WireGuard QR endpoint to Home Wi-Fi LAN (`192.168.18.57:51820`) with an optional Public IP / custom endpoint preset instead of a Tailscale IP (iOS only allows one active VPN profile at a time, so Tailscale disconnects the moment WireGuard turns on), and switched `AllowedIPs` to IPv4 `0.0.0.0/0` to avoid iOS IPv6 stalls.
- Split `LinuxVpnGateway` locking into `_op_lock` and `_lock` so `/api/status` polls never block while `connect()` is in progress, and added automatic failover across up to 3 candidate servers per region with live `status_detail` updates.
- Fixed iPhone PWA UI bugs in `us_proxy/web_ui/`: enforced `[hidden] { display: none !important; }` to hide the empty red error banner, gave `.spinner` `display: inline-block` so the connecting spinner renders inside the power button, removed monospace styling from `"Not connected"`, mapped raw provider slugs to clean display labels, arranged telemetry pills in a 2x2 grid with a live WireGuard handshake indicator, and prevented iOS Safari input auto-zoom (`16px` input font size).

## [2.4.1] - 2026-11-25

### Fixed

- `LinuxVpnGateway` (`us_proxy/linux_gateway.py`) now restores `wg0 -> eth0` passthrough on explicit `disconnect()` and on initial boot even when Kill Switch is enabled, so iPhone clients keep normal internet access when VPN is intentionally turned off while still blocking traffic if OpenVPN drops unexpectedly while connected.

## [2.4.0] - 2026-11-25

### Added

- Self-hosted Linux OpenVPN + WireGuard VPN gateway (`us_proxy/linux_gateway.py`) with container policy routing (`eth0` table `100`), WireGuard peer key generation (`wg0`, `10.66.66.0/24`, MTU `1360`), `iptables` NAT + kill switch + TCP MSS clamping, and `us-proxy gateway` CLI subcommand.
- Mobile-first iPhone PWA web app (`us_proxy/web_app.py`, `us_proxy/web_ui/`) served via stdlib `ThreadingHTTPServer` with live speed sparkline, country/provider picker, Kill Switch toggle, Speed Test, and an in-app iPhone WireGuard QR setup sheet powered by `us_proxy.qr.render_svg()`.
- `Dockerfile` and `docker-compose.yml` for isolated one-command deployment on a Linux home server.

## [2.3.2] - 2026-11-25

### Fixed

- `us_proxy/privileged_helper.py` (`HELPER_VERSION = "3"`) now passes `--script-security 1` instead of `--script-security 0` when launching OpenVPN, allowing OpenVPN 2.7.9 macOS built-in `/sbin/ifconfig` and `/sbin/route` calls to configure the `utun` interface while still blocking all external/user scripts.

## [2.3.1] - 2026-11-25

### Fixed

- `us_proxy/privileged_helper.py` (`HELPER_VERSION = "2"`) now launches OpenVPN directly as a root daemon (`--daemon us-proxy-vpn`) with `stderr` redirected to `/var/run/us-proxy/start.err` instead of `launchctl submit` inside `sudo`'s preserved `gui/<uid>` Aqua bootstrap domain, preventing `openvpn` from spawning unprivileged and failing to read `0700 root:wheel` `/var/run/us-proxy/profile.ovpn`.
- Helper `start`, `stop`, and `install()` now boot out any stuck `gui/<uid>/com.usproxy.vpn` and `system/com.usproxy.vpn` launchd jobs, `_cmd_start()` stops any live stale OpenVPN PID and exits early with log details if OpenVPN dies before creating `manage.sock`, `_cmd_stop()` falls back to `openvpn.pid` when `--pid` is omitted while still refusing non-OpenVPN PIDs, and `run_start()` defaults to a `20.0s` timeout.

## [2.3.0] - 2026-11-25

### Added

- One-time, root-owned macOS privileged helper in `us_proxy/privileged_helper.py` (`/usr/local/libexec/us-proxy-helper`, Python 3.9+ compatible under `#!/usr/bin/python3 -I`) and scoped `/etc/sudoers.d/us-proxy` rule (`visudo -cf` validated before installation), enabling passwordless `start`, `stop`, `killswitch-install`, `killswitch-remove`, and `dns-set` operations after a single install prompt.
- `VpnBackend(..., use_helper=...)` integration in `us_proxy/vpn_backend.py` so tunnel start, stop, region switching, server rotation, DNS switching, and `pf` kill switch toggling run with zero password prompts when the helper is installed, plus `helper_installed` in `status()`.
- `vpn helper status|install|uninstall [--json]` subcommands and `helper_installed` in `vpn status --json` in `us_proxy/cli.py`.

### Security

- The root helper strictly enforces fixed subcommands (`version`, `start`, `stop`, `killswitch-install`, `killswitch-remove`, `dns-set`), `SUDO_USER`/non-root user checks, path containment inside `~/.us-proxy` with symlink rejection, in-helper `.ovpn` directive sanitization (`--script-security 0`, runtime files under `0700` `/var/run/us-proxy`), non-OpenVPN PID kill refusal, strict `utunN`/IPv4 validation for `pf` rules, and `networksetup` service allowlisting.

## [2.2.0] - 2026-11-25

### Added

- Multi-provider free, no-account OpenVPN discovery in `us_proxy/vpn_providers.py`:
  - `vpngate` (VPNGate live CSV, `vpn`/`vpn` credentials).
  - `vpngate-mirror` (hourly GitHub VPNGate mirror pool with 30-minute disk cache, stale fallback, and lazy per-server `.ovpn` config fetching).
  - `riseup` (RiseupVPN LEAP v3 anonymous cert-only API with 24-hour `0600` credential caching).
  - `coopvpn` (CoopVPN LEAP v5 anonymous cert-only API with healthy gateway deduplication and 24-hour `0600` credential caching).
  - Parallel provider queries via `ThreadPoolExecutor`, per-provider disk caches under `~/.us-proxy/cache/`, and fault isolation returning `(results, provider_errors)`.
- `COUNTRY_REGIONS` and `country_region()` plus expanded country mappings and aliases (`PL`, `ES`, `IT`, `MX`, `MY`, `NO`, `HR`, `HU`, `CZ`, `UA`, `RU`, `AE`, `CL`, `CO`, `PE`, `IR`, `VE`, `GD`, etc.) in `us_proxy/geo.py`.
- `VpnBackend` traffic counters (`_interface_bytes()`), `speedtest()`, `provider` filtering, `start(server_id=..., switch=True)`, and `rotate(provider=...)` in `us_proxy/vpn_backend.py`.
- Machine-readable JSON CLI support (`--json`) across `vpn` commands, new subcommands `vpn providers` and `vpn speedtest`, plus `--provider`, `--server-id`, `--switch`, and `--no-egress` flags in `us_proxy/cli.py`.
- Native macOS SwiftUI menu bar app (`./us-proxy-menu`, `./macos/build-app.sh` producing `macos/build/FreeVPN.app`).

### Changed

- `VpnBackend.build_profile()` and `_launch_commands()` now support cert-only OpenVPN providers (omitting `auth-user-pass` and `--data-ciphers-fallback AES-128-CBC` when `username` is empty), filter mixed-provider candidates lazily without fetching unused non-primary configs, and resolve hostname remotes to IPv4 literals in `_relay_ips()` for `pfctl`.
- `VpnBackend.status(check_egress=False)` preserves recorded `ip`, `country`, `country_code`, `city`, and `egress` when the running PID matches `vpn.state`.

### Security

- Added `sanitize_ovpn_config()` in `us_proxy/vpn_backend.py` to strip dangerous and runtime-managed directives (`script-security`, `up`, `down`, `route-up`, `route-pre-down`, `ipchange`, `client-connect`, `client-disconnect`, `learn-address`, `auth-user-pass-verify`, `tls-verify`, `plugin`, `setenv`, `setenv-safe`, `management`, `management-client`, `daemon`, `log`, `log-append`, `writepid`, `status`, `cd`, `chroot`, `user`, `group`, `dhcp-option`, `dns`, `auth-user-pass`) and bare `key-direction` directives without `<tls-auth>`.

## [2.1.1] - 2026-11-24

### Fixed

- `USProxyServer._pipe()` and `_handle_connect()` now propagate half-close
  (`write_eof()`) at EOF and tear down the sibling relay task on connection
  errors, preventing CONNECT tunnels from deadlocking until timeout.
- `USProxyServer._build_http_head()` now sends origin-form URIs over HTTP
  upstream CONNECT tunnels instead of absolute-form URIs, and brackets IPv6
  literal hosts in `CONNECT` and `Host` headers.
- `USProxyServer._relay_response()` now treats client `writer` failures while
  sending the response head as client disconnects instead of marking a healthy
  upstream failed, retrying non-idempotent requests, or writing `502 Bad
  Gateway` onto the broken client stream.
- `ProxyPool.ensure_ready()` now serializes its readiness check, cooldown
  checks, and refresh under a dedicated lock so concurrent requests against an
  empty pool trigger one scrape instead of a stampede.
- `ProfileServer` now keeps `--once` alive past `HEAD` probes, percent-encodes
  and decodes profile filenames with spaces or special characters, and uses a
  completion event in `handle_once()` so downloads near the deadline or across
  handler threads do not spuriously time out.
- `VpnBackend.rotate()` and `vpn rotate` now support switching back to `--country
  US` from a non-US tunnel, reset the server index to `0` when switching
  countries without `--index`, and support `--no-killswitch`.
- `cli status`, `cli test`, `geo._parse_proxy()`, and `geo._build_opener()` now
  map wildcard listen addresses, bracket IPv6 hosts in proxy URLs, and raise
  `GeoLookupError` on invalid proxy ports or malformed URLs.
- `VpnBackend.build_profile()` now quotes OpenVPN `management` and
  `auth-user-pass` paths when they contain whitespace, quotes, or backslashes.
- `TorBackend` now records the running daemon's country and rejects mismatched
  `start()` requests, cleans up newly launched daemons when readiness or exit
  verification fails, and always runs at least one check in `verify_us_exit()`
  even when `timeout=0`.
- `VpnBackend._apply_leak_protection()` rollback now removes the `pf` kill
  switch before restoring the previous DNS resolvers.

## [2.1.0] - 2026-11-21

Delivers the free tunnel to an iPhone and to Windows. The iPhone cannot run the
Python proxy, so the phone and the PC both take the same artifact: a `.ovpn`
profile with the shared VPNGate login embedded, imported into an OpenVPN client.
macOS system integration (`mac`, `vpn`) stays macOS-only; the pieces below are
portable.

### Added

- `vpngate share` serves one exported profile over the LAN and prints a URL and
  a QR code, so a phone can import it by scanning instead of by cable or cloud
  drive. Options: `--host`, `--port`, `--output`, `--once`, `--timeout`,
  `--no-qr`, `--country`. The HTTP server answers only that one file
  (`/` and `/<name>.ovpn`) and everything else 404s.
- `vpngate export --embed-credentials` bakes the shared VPNGate `vpn`/`vpn`
  login into the profile, so the importing client never prompts. `vpngate
  share` always embeds it.
- `us_proxy.qr`: a standard-library QR encoder (byte mode, versions 1-10, all
  four error-correction levels) with an ANSI renderer and a quiet zone, so the
  QR code needs no `qrencode` or other external tool. Verified against
  `zxing-cpp` across versions 1-10 and every ECC level.
- `python -m us_proxy` entry point and a `us-proxy.cmd` launcher for Windows.
- README "Phones and Windows" section with import steps for OpenVPN Connect
  (iOS) and OpenVPN GUI (Windows), a reachability checklist (same Wi-Fi, no
  guest-network isolation, no phone VPN, macOS firewall), and AirDrop / Tailscale
  fallbacks for when the LAN path cannot work.

### Changed

- `vpn start`, `vpn stop` and `vpn rotate` now print a clear macOS-only message
  on other platforms instead of failing inside `osascript`.
- `vpngate share` prints a "fetching the server list" line before the slow
  VPNGate request, so the wait before the port binds is not mistaken for a
  broken share, and `--once --timeout N` gives up with a clear message instead
  of waiting forever.

### Security

- `vpngate share` is documented as an unauthenticated, single-file LAN server
  that is meant for a trusted network and for as long as the import takes; use
  `--once` or `--timeout` to bound it.

## [2.0.0] - 2026-11-15

This release supersedes the "DNS is not tunnelled by default" and plaintext
resolver notes from 1.2.5/1.2.6: DNS now resolves inside the tunnel, so there is
no resolver left outside it.

### Added

- DNS resolves inside the tunnel: the active network service is pointed at the
  first of `1.1.1.1` / `9.9.9.9` that answers through the tunnel, verified by a
  real lookup, with the previous resolvers saved for restore.
- A `pf` kill switch (anchor `com.usproxy`) that permits only loopback, the
  tunnel device, DHCP, LAN, link-local/multicast and the configured relays, and
  `block return`s all other IPv4 and IPv6. Installed after the egress check, its
  rule count verified, and removed by `vpn stop`.
- `vpn start --no-killswitch` to skip the firewall while keeping DNS in the
  tunnel.
- `vpn status` reports `Kill switch` and the in-tunnel `DNS`.

### Changed

- `vpn start` may ask for a second administrator prompt (installing the kill
  switch); `vpn stop` asks once (removing it).
- A tunnel that is already running when `vpn start` is invoked is now given the
  in-tunnel resolver and the kill switch instead of being reported unchanged.
- A failed start rolls back the firewall and the resolver along with the tunnel.
- Only relay-attributable failures demote a server in `bad_servers`. A tunnel
  whose US exit was verified is no longer blacklisted because the kill-switch or
  resolver step then failed, which used to retire working relays for good.
- A rollback message names the exit it actually observed (`egress was 116.x (KH),
  not US`) or says the lookup never completed, so a relay that stalls in the TLS
  handshake is no longer reported as a wrong-country exit.

### Removed

- The 1.2.5/1.2.6 DNS bypass design: `DNS_BYPASS_SERVERS`, `PROBE_HOST`, the
  `scutil --dns` discovery (`_system_resolvers`), the `extra_bypass` profile
  option, and the `route <resolver> 255.255.255.255 net_gateway` lines. With DNS
  inside the tunnel there is nothing to keep outside it.

### Fixed

- Asking for a second egress country while a tunnel is already up no longer
  treats the running tunnel as a wrong-country failure: it is left running with
  a message naming its country, instead of being torn down and its relay
  retired from the pool.
- The kill switch no longer cuts off the host's own localhost services. The
  loopback pass was written `pass out`, but macOS also evaluates a `127.0.0.1`
  connection on the inbound path, so that copy fell through to the block rule
  and every local listener (local model proxies, dev servers) timed out while
  the tunnel was up. It is now `pass quick on lo0 all`.
- `vpn stop` removes the kill switch on the management-socket, missing-pid and
  stale-pid paths. Previously each of those could return or raise with the
  anchor still loaded, leaving the host with no internet while the tunnel was
  gone.

### Security

- The kill switch refuses **outbound** traffic that cannot use the tunnel
  rather than letting it silently leave over the physical interface; global
  IPv6 is refused as well. It is not an inbound firewall. The rules are removed
  by `vpn stop` and by nothing else: if OpenVPN dies on its own the host stays
  blocked (that is the kill switch working) until `vpn stop` runs, and `vpn
  status` keeps reporting `Kill switch : ON` so the cause is visible.

## [1.2.6] - 2026-11-15

### Fixed

- `vpn start` now also routes the host's actually configured resolvers outside
  the tunnel (discovered from `scutil --dns`, bounded and failure-tolerant),
  instead of trusting a hardcoded single address; `1.1.1.1` is never bypassed
  because the egress probe dials it.

## [1.2.5] - 2026-11-15

### Changed

- The resolver the generated profile keeps outside the tunnel is now Cloudflare
  `1.0.0.1` instead of Google Public DNS (`8.8.8.8`, `8.8.4.4`). Google Public
  DNS forwards EDNS Client Subnet, so the authoritative servers queried through
  it were handed the host's real network prefix even while the tunnel carried
  all other traffic; Cloudflare does not forward ECS. `1.1.1.1` is deliberately
  left inside the tunnel because it is the egress probe endpoint
  (`https://1.1.1.1/cdn-cgi/trace`), whose whole point is to leave through the
  tunnel. DNS still leaves the tunnel in plaintext, as the README documents.

## [1.2.4] - 2026-11-15

### Fixed

- `vpn status` now reports the relay actually carrying traffic, read from the
  management socket with a log fallback, instead of the first remote in the
  profile.

## [1.2.3] - 2026-11-15

### Fixed

- Host DNS resolution no longer breaks while the tunnel is the primary
  interface: `redirect-gateway def1` hands the default route to `utun`, so
  `route 8.8.8.8 255.255.255.255 net_gateway` and `route 8.8.4.4
  255.255.255.255 net_gateway` keep the system resolvers reachable outside the
  tunnel and `getaddrinfo` keeps working. *(Those two addresses are superseded by
  `1.2.5` and `1.2.6`: the bypassed set is now `1.0.0.1` plus whatever resolvers
  the host actually has.)*
- mDNSResponder's cache is flushed after the routes change on `vpn start` and
  `vpn stop`, so a stale negative entry cannot outlive the tunnel.
- The tunnel is launched through `launchctl submit -l com.usproxy.vpn` instead of
  `openvpn --daemon` inside the `osascript` admin shell. macOS tears down the
  transient launchd coalition of `do shell script` seconds after `us-proxy`
  exits, which silently killed the tunnel; the launchd job outlives it.
- `vpn start` rolls the tunnel back when the egress verdict is not the target
  country (including a verdict it could not obtain), writing
  `running: false` and an error the CLI prints, instead of leaving a hijacked
  tunnel up. The rollback removes the `com.usproxy.vpn` launchd job, kills the
  pid and flushes DNS rather than only signalling through the management
  socket, so a rolled-back tunnel cannot be respawned by launchd and reinstall
  its routes after `vpn.state` says down.
- An already-running tunnel is egress-verified instead of trusted: a leftover
  `AUTH_FAILED` restart loop used to be reported `RUNNING` while the host still
  exited through its own IP, so `vpn start` now runs the same verdict and rolls
  the tunnel back when it is not the target country.
- A management-socket stop now removes the launchd job before it can respawn
  OpenVPN under the same config: the stop re-checks the pid after the socket
  SIGTERM, falls back to `launchctl remove` plus the kill and DNS flush when the
  tunnel is still there, and clears the pid file so a stale pid cannot
  short-circuit the next `vpn start`.
- The generated profile sets `connect-retry-max 1`, so OpenVPN tries each
  `remote` entry once instead of retrying a relay that answers `AUTH_FAILED`
  (VPNGate's session cap) forever. The restart loop it used to enter never
  advanced to the next remote, and the default server set is now eight remotes
  so walking past a bad relay still leaves options.

### Changed

- The generated profile sets `tun-mtu 1400` and `mssfix 1400`.
- Egress is verified with a DNS-free probe of `https://1.1.1.1/cdn-cgi/trace`
  first (`geo.trace_lookup`), falling back to the geolocation providers when the
  tunnel does not carry it. The probe deliberately leaves through the tunnel.
- DNS leaves the tunnel in plaintext by design: queries go to the host's own
  resolvers outside `utun`, so they are not tunnelled and are visible to the
  local network, as documented in the README.

## [1.2.2] - 2026-11-12

### Changed

- `vpngate.fetch_servers` merges VPNGate mirror-pool rows when the primary CSV
  yields fewer than six relays for the requested country, keeping the live
  primary CSV servers ahead of the historical mirror-pool servers even when a
  mirror row scores higher.

### Fixed

- `vpn start` no longer lets a relay-pushed `dhcp-option DNS` clobber macOS DNS:
  the generated profile ignores pushed DNS and disables OpenVPN's `dns-updown`
  hook.
- The profile now carries `auth-retry nointeract` and `connect-timeout 10`, so
  OpenVPN fails over to the next `remote` on `AUTH_FAILED` or a stalled
  handshake instead of exiting the daemon.
- The profile writes `management <socket> unix` and the ownership step chowns
  the management socket back to the user alongside the pid/log files.
- `vpn start` probes each candidate endpoint (TCP connect / UDP OpenVPN
  hard-reset) and demotes servers recorded in `vpn.state`'s `bad_servers`, so a
  previously blackholed relay is not retried first.
- A tunnel whose egress verdict is not US is recorded in `bad_servers` and
  stopped through the management socket, so it cannot keep hijacking the
  default route.

## [1.2.1] - 2026-11-12

### Added

- VPNGate mirror-pool fallback (`fetch_mirror_pool_servers`): when the primary
  CSV has zero OpenVPN relays for the selected country, servers are read from
  the `vpngate-list-mirror` JSON pool (index plus per-config documents) with
  reachability filtering.
- Empty-country guidance in `vpn list` / `vpn start`: countries without OpenVPN
  relays (such as `SG`) now print the currently active VPNGate countries and the
  Tor / HTTP proxy pool commands that work without OpenVPN.

### Fixed

- Non-US proxy pools now verify each candidate's egress country (via
  `geo.get_geo`) and drop mislabeled IPs; the check is skipped when explicit
  `sources`/`fetcher` are supplied so tests and custom sources stay offline.

## [1.2.0] - 2026-11-12

### Added

- Multi-country egress selection: `--country` / `-c` (ISO alpha-2 code, name or
  alias) on `start`, `test`, `pool list`, `pool refresh`, `vpngate list`,
  `vpngate export`, `vpn list`, `vpn start`, `vpn status`, `vpn rotate` and
  `tor start`, defaulting to `US` when unset.
- `us-proxy countries [--live]` lists the selectable countries and their
  aliases (`--live` also queries VPNGate for countries with active relays);
  `vpngate countries` and `vpn countries` give the live VPNGate list.
- Country resolution helpers (`SUPPORTED_COUNTRIES`, `COUNTRY_ALIASES`,
  `normalize_country`, `country_name`, `list_supported_countries`,
  `is_country_ip`) and country-aware backends: the proxy pool, Tor exit pinning
  (`--ExitNodes {sg}`), VPNGate filtering and the VPN tunnel's egress
  verification all follow the selected country.
- `get_servers`, `list_available_countries` (VPNGate) and `proxyscrape_url`,
  `geonode_url` (pool) expand the public surface.

## [1.1.0] - 2026-11-12

### Added

- macOS system-proxy integration (`mac on|off|status`).
- Verified US proxy pool with multi-source scraping, async health checks, failure tolerance (`max_failures`), and automatic replenishment.
- Tor US-exit backend (`tor start|stop|status`).
- Free VPNGate + OpenVPN US tunnel backend (`vpn list|start|stop|status|rotate`) with merged multi-remote profiles and OpenVPN-managed reconnection.

### Fixed

- Daemon mode now forwards `--pool-size`.
- Monosans source now enforces HTTP + US only.
- `test` and `mac on` resolve the active port from running state instead of assuming 8080.
- Active network service detection now prefers a real physical interface when the default route is a virtual `utun*` device.
- OpenVPN profile building skips unusable VPNGate candidates instead of aborting the whole start.
- CRLF-encoded VPNGate configs now parse (inline `<ca>/<cert>/<key>` blocks were previously missed).

## [1.0.0] - 2026-11-12

### Added

- Local HTTP/HTTPS forward proxy.
- Free US proxy pool.
- Public IP and geolocation (US) checks.
- VPNGate server listing and OpenVPN profile export.
- Command-line interface (`us-proxy`).
- Test suite.

# Research: Free US IP Routing Solutions on macOS

## 1. VPNGate CSV API

VPNGate provides a CSV endpoint that exports active volunteer relay servers along with client configuration data. — "Instead you can use CSV List to make your own VPN Gate client app." — http://www.vpngate.net/en/
The CSV API endpoint provides a comma-separated stream containing server hostnames, IP addresses, country codes, metrics, and base64-encoded OpenVPN configs. — "#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64" — http://www.vpngate.net/api/iphone/
Servers can be filtered for United States exits by checking column 7 (CountryShort == 'US') or column 6 (CountryLong == 'United States'). — "vpn145658542,47.151.18.4,467520,13,28125093,United States,US,14,0,132,2306317652,2weeks,COOL's owner" — http://www.vpngate.net/api/iphone/
The OpenVPN config data is stored inline as a Base64 string at the end of each CSV line. — "# OpenVPN 2.0 Sample Configuration File for PacketiX VPN / SoftEther VPN Server" — http://www.vpngate.net/api/iphone/
OpenVPN can be installed on macOS using Homebrew. — "brew install openvpn" — https://formulae.brew.sh/formula/openvpn
VPN Gate servers operate on volunteer-donated bandwidth with varying log retention policies. — "The 2885 Public VPN Relay Servers by volunteers around the world. You may connect to any of these VPN servers with: Username: 'vpn', Password: 'vpn'." — https://www.vpngate.net/en/
Connecting via system OpenVPN on macOS modifies system routing tables and virtual network interfaces, which typically requires root/administrator privileges. — "Start now and at startup: sudo brew services start openvpn" — https://formulae.brew.sh/formula/openvpn

## 2. Public Proxy Lists (ProxyScrape, GeoNode, GitHub Repositories)

ProxyScrape provides an automated HTTP API returning plaintext proxy lists filtered by country and protocol. — "4.144.146.21:80" — https://api.proxyscrape.com/v2/?request=displayproxies&protocol=http&timeout=10000&country=US&ssl=all&anonymity=all
GeoNode provides a JSON API allowing queries by country code, protocol, anonymity level, and latency. — "{\"data\":[{\"_id\":\"6ab298190c6a11b4ac9d3eda\",\"ip\":\"104.251.93.159\",\"anonymityLevel\":\"elite\",\"asn\":\"AS5650\",\"city\":\"Las Vegas\",\"country\":\"US\"" — https://proxylist.geonode.com/api/proxy-list?country=US&limit=10&page=1&sort_by=lastChecked&sort_type=desc
Public GitHub proxy lists curate hourly scraped and checked proxies with latency and protocol metadata. — "Free HTTP, SOCKS4 and SOCKS5 proxies, re-checked every hour." — https://raw.githubusercontent.com/monosans/proxy-list/main/README.md
Public proxies can be consumed directly without local proxy software via tools like curl. — "curl -x \"socks5h://$(head -n 1 socks5.txt)\" https://example.com" — https://raw.githubusercontent.com/monosans/proxy-list/main/README.md
Public proxies have very low longevity and poor reliability, often dying within hours. — "Expect them to die. A proxy that worked at the top of the hour may be gone by the next update, so download the list again instead of keeping an old copy." — https://raw.githubusercontent.com/monosans/proxy-list/main/README.md
Public proxies carry major security and eavesdropping concerns if traffic is not encrypted with TLS. — "These are open proxies collected from public sources. Whoever runs one can see, log and change everything that passes through it." — https://raw.githubusercontent.com/monosans/proxy-list/main/README.md

## 3. Tor with ExitNodes {US} on macOS

Tor can be installed as a standalone CLI daemon and service on macOS via Homebrew without requiring the full Tor Browser. — "brew install tor" — https://formulae.brew.sh/formula/tor
Tor defaults to running a local SOCKS proxy listening on 127.0.0.1 port 9050. — "SocksPort [address:]port|unix:path|auto [flags] [isolation flags] Open this port to listen for connections from SOCKS-speaking applications... (Default: 9050)" — https://manpages.debian.org/testing/tor/torrc.5.en.html
Tor provides an ExitNodes directive to restrict circuits to relays in specific countries or addresses. — "ExitNodes node,node,... A list of identity fingerprints, country codes, and address patterns of nodes to use as exit node---that is, a node that delivers traffic for you outside the Tor network." — https://manpages.debian.org/testing/tor/torrc.5.en.html
Setting ExitNodes to {US} restricts the final hop delivering traffic outside the Tor network to US nodes. — "A list of identity fingerprints, country codes, and address patterns of nodes to use as exit node" — https://manpages.debian.org/testing/tor/torrc.5.en.html
Tor provides StrictNodes configuration to enforce node selection restrictions strictly. — "If StrictNodes is set to 1, Tor will treat solely the ExcludeNodes option as a requirement to follow for all the circuits you generate, even if doing so will break functionality for you" — https://manpages.debian.org/testing/tor/torrc.5.en.html
Tor routes TCP application streams over an anonymizing overlay network but does not support UDP traffic directly. — "tor - The second-generation onion router ... tor provides a distributed network of servers or relays ('onion routers'). Users bounce their TCP streams, including web traffic, ftp, ssh, etc., around the network" — https://manpages.debian.org/testing/tor/torrc.5.en.html
Tor configuration options can be supplied via a torrc configuration file or directly as command-line arguments. — "Configuration options can be specified on the command line in the format --OptionName OptionValue, on the command line in the format OptionName OptionValue, or in a configuration file." — https://manpages.debian.org/testing/tor/torrc.5.en.html

## 4. Sing-box, Wireproxy, and Local Forwarders

Wireproxy connects to WireGuard endpoints and exposes local SOCKS5 and HTTP proxy listeners in userspace without requiring root privileges or system network interface configuration. — "wireproxy is a completely userspace application that connects to a wireguard peer, and exposes a socks5/http proxy or tunnels on the machine." — https://raw.githubusercontent.com/pufferffish/wireproxy/master/README.md
Wireproxy avoids the need for root permissions when establishing a proxy tunnel. — "You simply want to use wireguard as a way to proxy some traffic. You don't want root permission just to change wireguard settings." — https://raw.githubusercontent.com/pufferffish/wireproxy/master/README.md
Wireproxy supports exposing a local SOCKS5 proxy on 127.0.0.1. — "Socks5 creates a socks5 proxy on your LAN, and all traffic would be routed via wireguard. [Socks5] BindAddress = 127.0.0.1:25344" — https://raw.githubusercontent.com/pufferffish/wireproxy/master/README.md
Wireproxy supports exposing a local HTTP proxy on 127.0.0.1. — "http creates a http proxy on your LAN, and all traffic would be routed via wireguard. [http] BindAddress = 127.0.0.1:25345" — https://raw.githubusercontent.com/pufferffish/wireproxy/master/README.md
Sing-box can be installed on macOS via Homebrew. — "brew install sing-box" — https://formulae.brew.sh/formula/sing-box
Sing-box provides a mixed inbound that combines SOCKS4, SOCKS5, and HTTP proxy capabilities on a single local port. — "mixed inbound is a socks4, socks4a, socks5 and http server." — https://sing-box.sagernet.org/configuration/inbound/mixed/
Sing-box supports automatically configuring macOS system proxy settings upon startup and reverting them upon exit. — "Automatically set system proxy configuration when start and clean up when stop." — https://sing-box.sagernet.org/configuration/inbound/mixed/
Sing-box includes built-in Tor outbound support capable of invoking the local Tor executable with custom torrc settings. — "executable_path: The path to the Tor executable." — https://sing-box.sagernet.org/configuration/outbound/tor/

## Summary Comparison

VPNGate CSV API provides high bandwidth OpenVPN configs for free, but requires root/TUN privileges on macOS and frequent reconnections due to volunteer turnover. — UNSUPPORTED
Public proxy lists (ProxyScrape, GeoNode, GitHub) need no software installation, but suffer from extreme volatility, high failure rates, and plaintext security vulnerabilities. — UNSUPPORTED
Tor with ExitNodes {US} provides a guaranteed US egress IP on 127.0.0.1:9050 with no root required and persistent reliability, at the cost of higher latency and frequent website bot/CAPTCHA detection. — UNSUPPORTED
Sing-box or Wireproxy can expose an unprivileged local HTTP/SOCKS5 server on 127.0.0.1 and forward either to WireGuard peers or Tor, offering the cleanest integration on macOS. — UNSUPPORTED

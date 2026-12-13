# FreeVPN Linux gateway: WireGuard in, OpenVPN out, PWA on :8787.
#
# Base images are pinned by exact tag *and* digest so rebuilds are
# reproducible. To bump one, resolve the new digest with
#   docker buildx imagetools inspect <image>:<tag>
# and update the tag and digest together.
#   tailscale/tailscale:v1.104.7   (was :stable on 2026-12-12)
#   ghcr.io/sagernet/sing-box:v1.12.23
#   python:3.12.16-slim-trixie     (was :3.12-slim on 2026-12-12)
#   golang:1.24.13-alpine          (was :1.24-alpine on 2026-12-13)
FROM tailscale/tailscale:v1.104.7@sha256:72c1e19e0aedca96b8533bbb0b4368564410ff20b17e53b804eb6c1f04a31be4 AS tailscale-bin
FROM ghcr.io/sagernet/sing-box:v1.12.23@sha256:d91f0eb84d31031740b0dd3edd3b9da7b325c2e3c5a181dd9d8e09af24e69767 AS singbox-bin

# Apple Network Relay server (relay/): Go stdlib only, no module downloads.
FROM golang:1.24.13-alpine@sha256:8bee1901f1e530bfb4a7850aa7a479d17ae3a18beb6e09064ed54cfd245b7191 AS relay-builder
WORKDIR /src
COPY relay/ ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/freevpn-relay .

FROM python:3.12.16-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

# Build metadata. `make docker-build` fills these in; plain `docker build`
# still works with the defaults.
ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="freevpn-gateway" \
      org.opencontainers.image.description="us-proxy Linux gateway: WireGuard/Quick Tunnel in, free OpenVPN egress out, phone PWA on :8787" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.base.name="docker.io/library/python:3.12.16-slim-trixie"

# Layer order runs from least to most frequently changed, so editing Python
# code only rebuilds the last COPY. The runtime is stdlib-only: no pip layer.
RUN apt-get update && apt-get install -y --no-install-recommends \
    openvpn \
    wireguard-tools \
    iproute2 \
    iptables \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=tailscale-bin /usr/local/bin/tailscale /usr/local/bin/tailscaled /usr/local/bin/
# Quick Tunnel (VLESS over WebSocket) is served on /ws through port 8787.
COPY --from=singbox-bin /usr/local/bin/sing-box /usr/local/bin/sing-box
# Apple Network Relay (HTTP/2 CONNECT) for no-app iPhone/Mac setup. It only
# starts when FREEVPN_RELAY_HOST is set and a certificate is mounted at /certs.
COPY --from=relay-builder /out/freevpn-relay /usr/local/bin/freevpn-relay

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /app
COPY us-proxy /app/us-proxy
COPY us_proxy /app/us_proxy

# The container still needs NET_ADMIN and /dev/net/tun at run time (see
# docker-compose.yml) for wg0, tun0 and the iptables kill switch.
EXPOSE 8787/tcp
EXPOSE 51820/udp
EXPOSE 8443/tcp

# /healthz is the unauthenticated liveness endpoint of the web app.
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD ["python3", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8787/healthz', timeout=4)"]

ENTRYPOINT ["python3", "-m", "us_proxy", "gateway", "--host", "0.0.0.0", "--port", "8787", "--data-dir", "/data"]

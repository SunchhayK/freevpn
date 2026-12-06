FROM tailscale/tailscale:stable AS tailscale-bin
FROM ghcr.io/sagernet/sing-box:v1.12.23 AS singbox-bin

FROM python:3.12-slim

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

WORKDIR /app
COPY us_proxy /app/us_proxy
COPY us-proxy /app/us-proxy

ENV PYTHONUNBUFFERED=1
EXPOSE 8787/tcp
EXPOSE 51820/udp

ENTRYPOINT ["python3", "-m", "us_proxy", "gateway", "--host", "0.0.0.0", "--port", "8787", "--data-dir", "/data"]

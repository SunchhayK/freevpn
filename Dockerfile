FROM tailscale/tailscale:stable AS tailscale-bin

FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    openvpn \
    wireguard-tools \
    iproute2 \
    iptables \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=tailscale-bin /usr/local/bin/tailscale /usr/local/bin/tailscaled /usr/local/bin/

WORKDIR /app
COPY us_proxy /app/us_proxy
COPY us-proxy /app/us-proxy

ENV PYTHONUNBUFFERED=1
EXPOSE 8787/tcp
EXPOSE 51820/udp

ENTRYPOINT ["python3", "-m", "us_proxy", "gateway", "--host", "0.0.0.0", "--port", "8787", "--data-dir", "/data"]

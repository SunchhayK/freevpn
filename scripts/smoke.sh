#!/usr/bin/env bash
# Smoke-test the gateway web app without touching the network stack.
#
# Starts `us-proxy gateway --no-bootstrap` on a random high port with a
# throwaway data dir, probes a few HTTP endpoints, then stops it.
#
#   scripts/smoke.sh            # uses python3 from PATH
#   PYTHON=python3.13 scripts/smoke.sh
#
# Exit status is non-zero when a required endpoint fails.
set -euo pipefail

PYTHON="${PYTHON:-python3}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DATA_DIR="$(mktemp -d "${TMPDIR:-/tmp}/us-proxy-smoke.XXXXXX")"
LOG="$DATA_DIR/gateway.log"
PID=""

# Pick a free high port by binding to port 0.
PORT="${SMOKE_PORT:-$("$PYTHON" -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')}"
BASE="http://127.0.0.1:$PORT"

cleanup() {
  if [[ -n "$PID" ]] && kill -0 "$PID" 2>/dev/null; then
    kill "$PID" 2>/dev/null || true
    wait "$PID" 2>/dev/null || true
  fi
  rm -rf "$DATA_DIR"
}
trap cleanup EXIT INT TERM

# An empty FREEVPN_TOKEN disables the bearer check so /api/status is reachable.
cd "$ROOT"
FREEVPN_TOKEN="" "$PYTHON" -m us_proxy gateway \
  --no-bootstrap --host 127.0.0.1 --port "$PORT" --data-dir "$DATA_DIR" \
  >"$LOG" 2>&1 &
PID=$!

# Wait up to ~10s for the listener.
for _ in $(seq 1 50); do
  if curl -fsS -o /dev/null "$BASE/" 2>/dev/null; then
    break
  fi
  if ! kill -0 "$PID" 2>/dev/null; then
    echo "FAIL: gateway exited early" >&2
    cat "$LOG" >&2
    exit 1
  fi
  sleep 0.2
done

failures=0

# probe PATH EXPECTED... : pass when the status code is one of EXPECTED.
probe() {
  local path="$1"
  shift
  local code
  code="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 10 "$BASE$path" || echo 000)"
  for want in "$@"; do
    if [[ "$code" == "$want" ]]; then
      echo "ok   GET $path -> $code"
      return 0
    fi
  done
  echo "FAIL GET $path -> $code (want: $*)" >&2
  failures=$((failures + 1))
}

probe /                   200
probe /healthz            200
probe /sw.js              200
probe /static/sheets.js   200
probe /api/version        200
probe /api/diagnostics    200
probe /metrics            200

# /api/status shells out to `wg`. Outside the container (no wireguard-tools)
# it answers 400 with a JSON "No such file or directory" error; accept that as
# a warning unless SMOKE_STRICT=1 (set it when running inside the image).
status_body="$(curl -sS --max-time 15 -w '\n%{http_code}' "$BASE/api/status" || printf '\n000')"
status_code="${status_body##*$'\n'}"
status_json="${status_body%$'\n'*}"
if [[ "$status_code" == "200" ]]; then
  echo "ok   GET /api/status -> 200"
elif [[ "${SMOKE_STRICT:-0}" != "1" && "$status_code" == "400" \
    && "$status_json" == *"No such file or directory"* ]]; then
  echo "warn GET /api/status -> 400 (host lacks gateway tools: $status_json)"
else
  echo "FAIL GET /api/status -> $status_code: $status_json" >&2
  failures=$((failures + 1))
fi

if (( failures > 0 )); then
  echo "--- gateway log ---" >&2
  cat "$LOG" >&2
  exit 1
fi
echo "smoke: all checks passed on $BASE"

#!/usr/bin/env bash
# End-to-end smoke test using the real binaries: certs -> relay -> client -> echo.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$(pwd)
BIN="${BIN:-$ROOT/target/release}"
TMP=$(mktemp -d)
PIDS=()

cleanup() {
    for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null || true; done
    rm -rf "$TMP"
}
trap cleanup EXIT

# Pick four free local ports instead of hardcoding (18080 is often taken).
read -r CTRL_PORT ROUTE_PORT UP_PORT STATUS_PORT < <(python3 - <<'PY'
import socket
ports = []
socks = []
for _ in range(4):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    socks.append(s)
    ports.append(s.getsockname()[1])
print(*ports)
PY
)

"$BIN/rtunnel-cert" --dir "$TMP/certs" --san localhost --san 127.0.0.1 >/dev/null

cat >"$TMP/relay.toml" <<EOF
control_listen = "127.0.0.1:$CTRL_PORT"
status_listen = "127.0.0.1:$STATUS_PORT"
cert = "$TMP/certs/relay.crt"
key  = "$TMP/certs/relay.key"
ca   = "$TMP/certs/ca.crt"

[[route]]
name   = "api"
listen = "127.0.0.1:$ROUTE_PORT"
EOF

cat >"$TMP/client.toml" <<EOF
relay = "127.0.0.1:$CTRL_PORT"
server_name = "localhost"
cert = "$TMP/certs/client.crt"
key  = "$TMP/certs/client.key"
ca   = "$TMP/certs/ca.crt"
reconnect_ms = 200
heartbeat_ms = 1000

[[service]]
name  = "api"
local = "127.0.0.1:$UP_PORT"
EOF

# Upstream echo service.
python3 - "$UP_PORT" <<'PY' &
import socket, sys
port = int(sys.argv[1])
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", port))
s.listen()
while True:
    c, _ = s.accept()
    try:
        while True:
            data = c.recv(65536)
            if not data:
                break
            c.sendall(data)
    finally:
        c.close()
PY
PIDS+=($!)

"$BIN/rtunnel-relay" -c "$TMP/relay.toml" >"$TMP/relay.log" 2>&1 &
PIDS+=($!)
sleep 0.5
"$BIN/rtunnel-client" -c "$TMP/client.toml" >"$TMP/client.log" 2>&1 &
PIDS+=($!)

if ! python3 - "$ROUTE_PORT" <<'PY'
import socket, sys, time
port = int(sys.argv[1])
deadline = time.time() + 10
while time.time() < deadline:
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=1)
        s.sendall(b"smoke-test")
        data = b""
        while len(data) < 10:
            chunk = s.recv(1024)
            if not chunk:
                break
            data += chunk
        s.close()
        if data == b"smoke-test":
            print("SMOKE OK")
            sys.exit(0)
    except OSError:
        pass
    time.sleep(0.2)
print("SMOKE FAILED")
sys.exit(1)
PY
then
    echo "--- relay log ---"; cat "$TMP/relay.log"
    echo "--- client log ---"; cat "$TMP/client.log"
    exit 1
fi

if ! python3 - "$STATUS_PORT" <<'PY'
import json, socket, sys, time
port = int(sys.argv[1])
deadline = time.time() + 5
while time.time() < deadline:
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=1)
        s.sendall(b"GET /status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        data = b""
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            data += chunk
        s.close()
        head, body = data.split(b"\r\n\r\n", 1)
        if not head.startswith(b"HTTP/1.1 200"):
            continue
        route = json.loads(body)["routes"]["api"]
        if (
            route["client_online"] is True
            and route["total_connections"] >= 1
            and route["bytes_from_users"] >= 10
            and route["bytes_to_users"] >= 10
        ):
            print("STATUS OK")
            sys.exit(0)
    except (OSError, ValueError, KeyError, TypeError):
        pass
    time.sleep(0.2)
print("STATUS FAILED")
sys.exit(1)
PY
then
    echo "--- relay log ---"; cat "$TMP/relay.log"
    echo "--- client log ---"; cat "$TMP/client.log"
    exit 1
fi

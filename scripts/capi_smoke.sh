#!/usr/bin/env bash
# C ABI smoke test: compile the C++ demo against libfrpc, run a real relay +
# client through the shared library, and push bytes through the tunnel.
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

command -v g++ >/dev/null || { echo "g++ is required" >&2; exit 1; }
[ -f "$BIN/libfrpc.so" ] || { echo "missing $BIN/libfrpc.so; run cargo build --release" >&2; exit 1; }

g++ -std=c++17 -Wall -Wextra -Werror -Iinclude examples/cpp/frpc_demo.cpp \
    -L"$BIN" -lfrpc -Wl,-rpath,"$BIN" -o "$TMP/frpc_demo"

read -r CTRL_PORT DATA_PORT ROUTE_PORT UP_PORT < <(python3 - <<'PY'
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
data_listen    = "127.0.0.1:$DATA_PORT"
cert = "$TMP/certs/relay.crt"
key  = "$TMP/certs/relay.key"
ca   = "$TMP/certs/ca.crt"
data_timeout_ms = 3000

[[route]]
name   = "api"
listen = "127.0.0.1:$ROUTE_PORT"
EOF

python3 - "$CTRL_PORT" "$DATA_PORT" "$TMP" "$UP_PORT" >"$TMP/client.json" <<'PY'
import json
import sys

ctrl, data, tmp, up = sys.argv[1:]
print(json.dumps({
    "relay": f"127.0.0.1:{ctrl}",
    "data_relay": f"127.0.0.1:{data}",
    "server_name": "localhost",
    "cert": f"{tmp}/certs/client.crt",
    "key": f"{tmp}/certs/client.key",
    "ca": f"{tmp}/certs/ca.crt",
    "reconnect_ms": 200,
    "heartbeat_ms": 1000,
    "service": [{"name": "api", "local": f"127.0.0.1:{up}"}],
}))
PY

python3 - "$UP_PORT" <<'PY' &
import socket
import sys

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

"$TMP/frpc_demo" "$TMP/client.json" 10 >"$TMP/demo.log" 2>&1 &
DEMO=$!
PIDS+=($DEMO)

if ! python3 - "$ROUTE_PORT" <<'PY'
import socket
import sys
import time

port = int(sys.argv[1])
deadline = time.time() + 10
while time.time() < deadline:
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=1)
        s.sendall(b"capi-smoke")
        data = b""
        while len(data) < 10:
            chunk = s.recv(1024)
            if not chunk:
                break
            data += chunk
        s.close()
        if data == b"capi-smoke":
            print("CAPI SMOKE OK")
            sys.exit(0)
    except OSError:
        pass
    time.sleep(0.1)
print("CAPI SMOKE FAILED")
sys.exit(1)
PY
then
    echo "--- relay log ---"; cat "$TMP/relay.log"
    echo "--- demo log ---"; cat "$TMP/demo.log"
    exit 1
fi

wait "$DEMO" || true
grep -q '"running":true' "$TMP/demo.log" || {
    echo "unexpected demo status:"; cat "$TMP/demo.log"; exit 1;
}

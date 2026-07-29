#!/bin/sh
set -eu

PROJECT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
DEMO_DIR=${LH96_DEMO_DIR:-"$PROJECT_DIR/var/demo"}
PROXY_PORT=${LH96_DEMO_PORT:-18096}
ORIGIN_PORT=${LH96_ORIGIN_PORT:-19096}
STATE_DIR="$DEMO_DIR/state"
CACHE_DIR="$DEMO_DIR/cache"
PASSWORD_FILE="$DEMO_DIR/demo-password.txt"
MAIL_MARKER="$DEMO_DIR/.mail-imported"
ORIGIN_PID=
PROXY_PID=

cleanup()
{
    if [ -n "$PROXY_PID" ]; then
        kill "$PROXY_PID" 2>/dev/null || true
        wait "$PROXY_PID" 2>/dev/null || true
    fi
    if [ -n "$ORIGIN_PID" ]; then
        kill "$ORIGIN_PID" 2>/dev/null || true
        wait "$ORIGIN_PID" 2>/dev/null || true
    fi
}
trap cleanup EXIT INT TERM

cd "$PROJECT_DIR"
make
mkdir -p "$DEMO_DIR" "$STATE_DIR" "$CACHE_DIR"

if [ ! -f "$STATE_DIR/users.db" ]; then
    umask 077
    printf '%s\n' 'beacon-lamp' >"$PASSWORD_FILE"
    ./build/lighthouse96 useradd \
        --state "$STATE_DIR" \
        --username demo \
        --password-file "$PASSWORD_FILE" \
        --admin
fi

if [ ! -f "$MAIL_MARKER" ]; then
    ./build/lighthouse96 mail-import \
        --state "$STATE_DIR" \
        --username demo \
        --file "$PROJECT_DIR/tests/fixtures/demo.eml"
    touch "$MAIL_MARKER"
fi

python3 -m http.server "$ORIGIN_PORT" \
    --bind 127.0.0.1 \
    --directory "$PROJECT_DIR/tests/fixtures" \
    >"$DEMO_DIR/origin.log" 2>&1 &
ORIGIN_PID=$!

./build/lighthouse96 \
    --listen 127.0.0.1 \
    --port "$PROXY_PORT" \
    --cache "$CACHE_DIR" \
    --state "$STATE_DIR" \
    --capacity 67108864 \
    --max-object 4194304 \
    >"$DEMO_DIR/lighthouse.log" 2>&1 &
PROXY_PID=$!

attempt=0
while [ "$attempt" -lt 100 ]; do
    if curl --silent --fail --max-time 1 --noproxy '' \
        --proxy "http://127.0.0.1:$PROXY_PORT" \
        "http://lighthouse.local/" >/dev/null 2>&1; then
        break
    fi
    attempt=$((attempt + 1))
    sleep 0.05
done
if [ "$attempt" -eq 100 ]; then
    echo "Lighthouse failed to start; see $DEMO_DIR/lighthouse.log" >&2
    exit 1
fi

# Prime two public documents so search and offline-pack pages have immediate
# content. Re-running the script demonstrates cache HIT and object reuse.
curl --silent --fail --max-time 5 --noproxy '' \
    --proxy "http://127.0.0.1:$PROXY_PORT" \
    "http://127.0.0.1:$ORIGIN_PORT/demo.html" >/dev/null
curl --silent --fail --max-time 5 --noproxy '' \
    --proxy "http://127.0.0.1:$PROXY_PORT" \
    "http://127.0.0.1:$ORIGIN_PORT/hello.txt" >/dev/null

cat <<EOF

Lighthouse 96 demo is running.

  HTTP proxy: 127.0.0.1:$PROXY_PORT
  Home:       http://lighthouse.local/
  User:       demo
  Password:   beacon-lamp
  Origin:     http://127.0.0.1:$ORIGIN_PORT/demo.html
  Origin PID: $ORIGIN_PID

Configure the browser's HTTP proxy, then open the Home URL.
Try Search: "distributed", Mail, Subscriptions, and Offline packs.
Run "kill $ORIGIN_PID" in another terminal, then reopen the Origin URL to
demonstrate that the cached page remains available.

Logs and durable demo data: $DEMO_DIR
Press Ctrl-C to stop.
EOF

wait "$PROXY_PID"
PROXY_PID=

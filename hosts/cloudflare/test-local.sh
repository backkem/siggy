#!/bin/bash
# The Workers host's local checks (README.md): builds the Worker, runs it
# under the local runtime (wrangler dev, workerd) on loopback, and runs
# against it the host-independent wire cases and the Rust client's doorbell
# rendezvous. Needs Node, pnpm, worker-build and wasm-bindgen-cli (README.md).
# No Cloudflare account: the local runtime needs none.
#
#   hosts/cloudflare/test-local.sh            # all of it
#   PORT=8787 HOLD=45 hosts/cloudflare/test-local.sh
#   ONLY=doorbell hosts/cloudflare/test-local.sh  # one rendezvous alone, to count its requests
#   ONLY=wire hosts/cloudflare/test-local.sh
#   POW_BITS=0 SEND_POW_BITS=0 hosts/cloudflare/test-local.sh   # without proof of work
set -u
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
port="${PORT:-8787}"
hold="${HOLD:-45}"
only="${ONLY:-}"
log="${LOG:-$here/.wrangler/test-local.log}"
cd "$here"

pnpm install --frozen-lockfile --silent || exit 1
export WASM_BINDGEN_BIN="${WASM_BINDGEN_BIN:-$(command -v wasm-bindgen)}"
# The local variables, written afresh on every run and never committed
# (.gitignore): a made-up K_CHANNEL and the objects' event log. The Worker
# then runs with the policy wrangler.toml ships, proof of work required;
# POW_BITS or SEND_POW_BITS in the environment override it.
{
  printf 'K_CHANNEL=%s\nLOG_OBJECT_EVENTS=on\n' "$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  if [ -n "${POW_BITS:-}" ]; then printf 'POW_BITS=%s\n' "$POW_BITS"; fi
  if [ -n "${SEND_POW_BITS:-}" ]; then printf 'SEND_POW_BITS=%s\n' "$SEND_POW_BITS"; fi
} > .dev.vars
mkdir -p "$(dirname "$log")"
# A fresh state directory: alarms left by an earlier run would fire in this one.
state="$(mktemp -d)"
pnpm exec wrangler dev --ip 127.0.0.1 --port "$port" --persist-to "$state" --show-interactive-dev-session=false > "$log" 2>&1 &
dev=$!
stop() { kill "$dev" 2>/dev/null; wait "$dev" 2>/dev/null; rm -rf "$state"; }
trap stop EXIT
for _ in $(seq 1 180); do
  curl -sf -o /dev/null "http://127.0.0.1:$port/v1/info" && break
  kill -0 "$dev" 2>/dev/null || { echo "wrangler dev exited:"; tail -30 "$log"; exit 1; }
  sleep 1
done
curl -sf -o /dev/null "http://127.0.0.1:$port/v1/info" || { echo "the Worker did not start:"; tail -30 "$log"; exit 1; }
echo "the Worker runs at http://127.0.0.1:$port (log: $log)"

status=0
cd "$root"
if [ "$only" != doorbell ]; then
  SIGGY_WIRE_RELAY="http://127.0.0.1:$port" cargo test -q -p siggy-host-standalone --test wire remote:: -- --ignored || status=1
fi
if [ "$only" != wire ]; then
  SIGGY_DOORBELL_RELAY="http://127.0.0.1:$port" SIGGY_DOORBELL_HOLD_SECS="$hold" \
    cargo test -q -p siggy-integration-tests --test suite doorbell::a_peer_waiting_on_another_hosts -- --ignored --nocapture || status=1
fi

echo "--- requests the Worker answered (method, path, status):"
grep -oE "(GET|POST|OPTIONS) /[^ ]* [0-9]{3}" "$log" | sort | uniq -c
echo "--- channel objects started (first use, or waking from hibernation if holding sockets):"
grep -oE "siggy: (Signal|Doorbell) object: started.*" "$log" | sort | uniq -c
echo "--- channel object events, by kind:"
grep -oE "siggy: (Signal|Doorbell) object: .*" "$log" | sed -E "s/[0-9]+/n/g" | sort | uniq -c
echo "--- errors logged by the Worker:"
grep -E "siggy: (configuration|a channel object|the .* binding|relay-core)" "$log" || echo "none"
exit $status

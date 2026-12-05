#!/usr/bin/env bash
# Doorway's signing code against a real node taken through the height the rules change
# (test/height.e2e.mts). One node mining to a Doorway key's address and a second that follows it
# (a node does not mine with no peer), real proof of work, on this machine's own ports and in a
# temporary folder; the two are given no peers but each other, so nothing reaches the real network.
#
# The node is a debug build of the branch with the rule change that lets a test name the height:
#   cargo build --features test-height --bin csd
# Usage:   CSD=/path/to/that/csd [H=10] app/resolver/test/height.sh
# Debug builds mine slowly: allow about half an hour.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/../../.." && pwd)"
CSD="${CSD:?set CSD to a csd built with --features test-height}"
H="${H:-10}"; PORT="${PORT:-28801}"
RUN="$(mktemp -d "${TMPDIR:-/tmp}/doorway-height.XXXXXX")"
cd "$HERE/.."
npx esbuild test/height.e2e.mts --bundle --platform=node --format=esm --outfile="$RUN/e2e.mjs" --log-level=warning
KEYS="$(node "$RUN/e2e.mjs" newkey)"
ADDR="$(node -e 'console.log(JSON.parse(process.argv[1]).address)' "$KEYS")"
CSD_TEST_PQ_HEIGHT="$H" "$CSD" node --datadir "$RUN/db" --rpc "127.0.0.1:$PORT" --genesis "$ROOT/genesis.bin" \
  --p2p-listen "/ip4/127.0.0.1/tcp/$((PORT + 10))" --mine --miner-addr20 "$ADDR" >"$RUN/node.log" 2>&1 &
NODE_PID=$!; PEER_PID=
trap 'kill $NODE_PID $PEER_PID 2>/dev/null || true; wait 2>/dev/null || true; [[ "${DONE:-}" == 1 ]] && rm -rf "$RUN" || echo "kept: $RUN" >&2' EXIT
for _ in $(seq 60); do curl -sf "http://127.0.0.1:$PORT/tip" >/dev/null && break; sleep 1; done
PEER="$(curl -sf "http://127.0.0.1:$PORT/p2p/info" | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>console.log(JSON.parse(s).peer_id))')"
CSD_TEST_PQ_HEIGHT="$H" "$CSD" node --datadir "$RUN/db2" --rpc "127.0.0.1:$((PORT + 1))" --genesis "$ROOT/genesis.bin" \
  --p2p-listen "/ip4/127.0.0.1/tcp/$((PORT + 11))" --bootnodes "/ip4/127.0.0.1/tcp/$((PORT + 10))/p2p/$PEER" >"$RUN/node2.log" 2>&1 &
PEER_PID=$!
[[ "$(curl -sf "http://127.0.0.1:$PORT/rules" | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>console.log(JSON.parse(s).switch_on_height))')" == "$H" ]] || { echo "the node does not carry the height $H (was it built with --features test-height?)" >&2; exit 2; }
echo "the height is $H; the node mines to $ADDR"
NODE="http://127.0.0.1:$PORT" KEY="$(node -e 'console.log(JSON.parse(process.argv[1]).key)' "$KEYS")" SECRET="$(node -e 'console.log(JSON.parse(process.argv[1]).secret)' "$KEYS")" H="$H" node "$RUN/e2e.mjs" run
DONE=1

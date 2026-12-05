#!/usr/bin/env bash
# A local network of real nodes taken through the height the rules change.
#
#   n1  updated, mines
#   n2  updated, follows n1, told to pass on whatever the rules allow (--min-fee 10000 --min-fee-per-byte 1)
#   n3  not updated: the binary of the release before the change, follows n1
#
# Real proof of work from the real first block, on this machine's own ports, in a temporary
# folder. No node here is given any peer but n1, so nothing reaches the real network.
#
# What it does, and checks at each step:
#   1. Before the height: the miner's address is bound to a new key with `csd wallet key-record`,
#      signed with its old key. All three nodes take the block; n1 and n2 show the key record.
#   2. Through the height: n1 and n2 go on together. n3 follows too, as long as blocks carry
#      nothing the old rules refuse.
#   3. After the height: the wallet refuses to make a second key record with the old key. The
#      node lists as available only the coin that is no young reward, and `csd spend` with the new
#      key (`--privkey <newkey>@<address>`) picks it and pays. n2 takes that block. n3 does not,
#      and stays at the block before it.
#   4. The price is the node's own: a payment at the floor of the rules (0.0001) is not taken by
#      n1, which asks 0.001 as every node does by default, and is taken by n2.
#   5. n2 is stopped and started again, and comes back to n1's tip with the same key record.
#
# Build first, both in debug:
#   new binary   cargo build --features test-height --bin csd       (on the branch with the change)
#   old binary   cargo build --bin csd                               (on the release before it)
# `test-height` lets the environment name the height and changes nothing else; it cannot be built
# for release.
#
# Usage:   OLD_BIN=/path/to/old/csd [NEW_BIN=target/debug/csd] [H=12] [KEEP=1] scripts/height.sh
# With KEEP=1 the network is left running when every check has passed, mining on, so that other
# software can be tried against it after the height (a pool's payout tool, a wallet): it prints
# where each node answers and the miner's keys, and stops when this script is interrupted.
# The first block is the genesis.bin at the root of the repository. Debug builds mine slowly:
# allow about half an hour in all.
# Leaves its folder behind when a check fails, with each node's log in it.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
NEW_BIN="${NEW_BIN:-$ROOT/target/debug/csd}"
OLD_BIN="${OLD_BIN:?set OLD_BIN to a csd built from the release before the change}"
GENESIS="${GENESIS:-$ROOT/genesis.bin}"
H="${H:-12}"
BASE_PORT="${BASE_PORT:-28700}"
RUN="${RUN:-$(mktemp -d "${TMPDIR:-/tmp}/csd-height.XXXXXX")}"

for f in "$NEW_BIN" "$OLD_BIN"; do [[ -x "$f" ]] || { echo "not found: $f" >&2; exit 2; }; done
command -v jq >/dev/null && command -v curl >/dev/null || { echo "needs jq and curl" >&2; exit 2; }

rpc() { echo "127.0.0.1:$((BASE_PORT + $1))"; }
p2p() { echo "/ip4/127.0.0.1/tcp/$((BASE_PORT + 10 + $1))"; }
get() { curl -sf --max-time 10 "http://$(rpc "$1")$2"; }
height() { get "$1" /tip | jq -r '.height // empty' 2>/dev/null || true; }
hash_at() { get "$1" "/block/height/$2" | jq -r 'select(.ok) | .hash' 2>/dev/null || true; }

declare -A PID
start() { # name number binary [node options...]
  local name="$1" n="$2" bin="$3"; shift 3
  CSD_TEST_PQ_HEIGHT="$H" "$bin" node --datadir "$RUN/$name" --rpc "$(rpc "$n")" --genesis "$GENESIS" \
    --p2p-listen "$(p2p "$n")" "$@" >>"$RUN/$name.log" 2>&1 &
  PID[$name]=$!
}
stop() { kill "${PID[$1]}" 2>/dev/null || true; wait "${PID[$1]}" 2>/dev/null || true; }
FAILED=0
cleanup() {
  for name in "${!PID[@]}"; do kill "${PID[$name]}" 2>/dev/null || true; done
  wait 2>/dev/null || true
  if [[ "$FAILED" == 0 ]]; then rm -rf "$RUN"; else echo "logs kept in $RUN" >&2; fi
}
trap cleanup EXIT
fail() { FAILED=1; echo "FAIL  $*" >&2; exit 1; }
ok() { echo "ok    $*"; }
wait_until() { # seconds, what, command...
  local secs="$1" what="$2"; shift 2
  local end=$((SECONDS + secs))
  until "$@"; do (( SECONDS < end )) || fail "waited ${secs}s for: $what"; sleep 2; done
}
at_least() { local h; h="$(height "$1")"; [[ -n "$h" && "$h" -ge "$2" ]]; }
same_at() { # height, node, node: both hold the same block there
  local a b; a="$(hash_at "$2" "$1")"; b="$(hash_at "$3" "$1")"; [[ -n "$a" && "$a" == "$b" ]]
}

echo "the height is $H; folder $RUN"

[[ -f "$GENESIS" ]] || { echo "not found: $GENESIS" >&2; exit 2; }

# ── the miner's keys ─────────────────────────────────────────────────────────
"$NEW_BIN" wallet new >"$RUN/old-key.txt"
OLD_KEY="$(awk '/^privkey:/ {print $2}' "$RUN/old-key.txt")"
ADDR="$(awk '/^addr20:/ {print $2}' "$RUN/old-key.txt")"
"$NEW_BIN" wallet new-key >"$RUN/new-key.txt"
NEW_KEY="$(awk '/^newkey:/ {print $2}' "$RUN/new-key.txt")"
COMMITMENT="$(awk '/^commitment:/ {print $2}' "$RUN/new-key.txt")"

# ── three nodes ──────────────────────────────────────────────────────────────
start n1 1 "$NEW_BIN" --mine --miner-addr20 "$ADDR"
wait_until 60 "n1 to answer" get 1 /tip >/dev/null
PEER="$(get 1 /p2p/info | jq -r '.peer_id')"
[[ -n "$PEER" && "$PEER" != null ]] || fail "n1 did not say its peer id"
BOOT="$(p2p 1)/p2p/$PEER"
start n2 2 "$NEW_BIN" --bootnodes "$BOOT" --min-fee 10000 --min-fee-per-byte 1
start n3 3 "$OLD_BIN" --bootnodes "$BOOT"
wait_until 60 "n2 and n3 to answer" bash -c "curl -sf http://$(rpc 2)/tip >/dev/null && curl -sf http://$(rpc 3)/tip >/dev/null"
[[ "$(get 1 /rules | jq -r '.switch_on_height')" == "$H" ]] || fail "n1 does not carry the height $H (was it built with --features test-height?)"
get 3 /rules >/dev/null 2>&1 && fail "n3 answers /rules: it is not a binary from before the change"
ok "three nodes up: two carry the height, one is from before the change"

# ── 1. before the height: a key record ───────────────────────────────────────
wait_until 600 "the first blocks" at_least 1 2
(( $(height 1) < H - 4 )) || fail "the network is already at $(height 1): too close to the height $H to bind before it. Use a larger H."
COIN="$(get 1 "/utxos/${ADDR#0x}" | jq -r '[.utxos[]] | sort_by(.height) | .[0] | "\(.txid):\(.vout):\(.value)"')"
[[ "$COIN" == 0x*:*:* ]] || fail "no coin for the miner's address yet"
"$NEW_BIN" wallet key-record --privkey "$OLD_KEY" --newkey "$NEW_KEY" --input "$COIN" --fee 25000000 \
  --rpc-url "http://$(rpc 1)" >"$RUN/key-record.json" || fail "the wallet could not make the key record"
jq -e '.submit.resp.ok == true' "$RUN/key-record.json" >/dev/null || fail "n1 refused the key record: $(jq -c .submit "$RUN/key-record.json")"
RECORD="$(jq -r .txid "$RUN/key-record.json")"
CHANGE="$(jq -r '.tx.outputs[0].value' "$RUN/key-record.json")"
bound() { [[ "$(get "$1" "/key/${ADDR#0x}" | jq -r '.key.commitment // empty')" == "$COMMITMENT" ]]; }
wait_until 600 "the key record in a block on n1" bound 1
BOUND_AT="$(get 1 "/key/${ADDR#0x}" | jq -r .key.height)"
(( BOUND_AT < H )) || fail "the key record was mined at $BOUND_AT, not before the height $H"
wait_until 120 "the key record on n2" bound 2
wait_until 120 "n3 at the key record's block" same_at "$BOUND_AT" 1 3
ok "before the height (block $BOUND_AT): the address is bound to its new key on both updated nodes, and the old node took the block"

# ── 2. through the height ────────────────────────────────────────────────────
wait_until 1800 "n1 past the height" at_least 1 $((H + 1))
wait_until 120 "n2 at the height" same_at "$H" 1 2
[[ "$(get 1 /rules | jq -r .new_rules)" == true ]] || fail "n1 says the new rules do not apply after the height"
wait_until 120 "n3 at the height" same_at "$H" 1 3
ok "through the height: the updated nodes go on together, and the old node follows blocks that carry nothing new"

# ── 3. after the height: the new key signs ───────────────────────────────────
if "$NEW_BIN" wallet key-record --privkey "$OLD_KEY" --newkey "$NEW_KEY" --input "$RECORD:0:$CHANGE" --fee 100000 \
    --rpc-url "http://$(rpc 1)" >"$RUN/second-record.txt" 2>&1; then
  fail "the wallet made a second key record with the old key"
fi
grep -q "already has a key record" "$RUN/second-record.txt" || fail "the wallet refused for another reason: $(head -c 300 "$RUN/second-record.txt")"
ok "the wallet will not make a second key record with the old key"

# The command picks its own coin. The address holds one coin that is no reward (the key record's
# change) and a reward for every block, none of them 100 blocks old: only the first can be spent.
AVAILABLE="$(get 1 "/utxos/${ADDR#0x}?available=true" | jq -c '[.utxos[] | {coinbase, value}]')"
[[ "$AVAILABLE" == "[{\"coinbase\":false,\"value\":$CHANGE}]" ]] || fail "after the height the node lists as available: $AVAILABLE (expected only the coin that is no reward)"
HOME="$RUN" "$NEW_BIN" spend --privkey "${NEW_KEY}@${ADDR}" --output "${ADDR}:1000000" --fee 100000 \
  --rpc-url "http://$(rpc 1)" >"$RUN/spend.json" || fail "the wallet could not pay with the new key: $(tail -c 300 "$RUN/spend.json")"
jq -e '.submit.resp.ok == true' "$RUN/spend.json" >/dev/null || fail "n1 refused the payment signed with the new key: $(jq -c .submit "$RUN/spend.json")"
SPEND="$(jq -r .txid "$RUN/spend.json")"
mined() { get 1 "/tx/${SPEND#0x}" | jq -e '.ok and (.height != null)' >/dev/null 2>&1; }
wait_until 900 "the new-key payment in a block" mined
SPENT_AT="$(get 1 "/tx/${SPEND#0x}" | jq -r .height)"
wait_until 120 "n2 at the new-key payment's block" same_at "$SPENT_AT" 1 2
ok "after the height (block $SPENT_AT): a payment signed with the new key is mined, and the other updated node takes it"

wait_until 900 "n1 two blocks further" at_least 1 $((SPENT_AT + 2))
sleep 10
N3="$(height 3)"
[[ "$N3" == "$((SPENT_AT - 1))" ]] || fail "the old node is at $N3; it should have stopped at $((SPENT_AT - 1)), the block before the first one that uses the new form"
ok "the node from before the change stopped at block $N3, before the first block that uses the new form"

# ── 4. the price is the node's own ───────────────────────────────────────────
[[ "$(get 1 /rules | jq -c '[.min_fee.per_tx, .node_min_fee.per_tx]')" == "[10000,100000]" ]] || fail "n1 says of its floors: $(get 1 /rules | jq -c '{min_fee, node_min_fee}')"
[[ "$(get 2 /rules | jq -c '[.min_fee.per_tx, .node_min_fee.per_tx]')" == "[10000,10000]" ]] || fail "n2 says of its floors: $(get 2 /rules | jq -c '{min_fee, node_min_fee}')"
HOME="$RUN" "$NEW_BIN" spend --privkey "${NEW_KEY}@${ADDR}" --output "${ADDR}:500000" --fee 10000 \
  --rpc-url "http://$(rpc 1)" >"$RUN/cheap.json" || fail "the wallet could not sign the payment at the rules' floor: $(tail -c 300 "$RUN/cheap.json")"
jq -e '.submit.resp.ok == false' "$RUN/cheap.json" >/dev/null || fail "n1 took a payment below its own floor: $(jq -c .submit "$RUN/cheap.json")"
grep -q "below what this node passes on" "$RUN/cheap.json" || fail "n1 refused the payment for another reason: $(jq -c .submit "$RUN/cheap.json")"
CHEAP="$(jq -r .txid "$RUN/cheap.json")"
TAKEN="$(jq -c '{tx: .tx}' "$RUN/cheap.json" | curl -s --max-time 30 -X POST -H 'content-type: application/json' --data-binary @- "http://$(rpc 2)/tx/submit")"
[[ "$(jq -r .ok <<<"$TAKEN")" == true ]] || fail "n2, told to ask no more than the rules, refused it: $TAKEN"
sleep 5
POOL1="$(get 1 /mempool/txids)"; POOL2="$(get 2 /mempool/txids)"
[[ "$POOL2" == *"${CHEAP#0x}"* ]] || fail "n2 does not hold the payment it took"
[[ "$POOL1" != *"${CHEAP#0x}"* ]] || fail "n1 holds a payment below its own floor, passed on by n2"
ok "the price is the node's own: a payment at the floor of the rules is not taken by n1 at its default, and is taken by n2"

# ── 5. a restart ─────────────────────────────────────────────────────────────
stop n2
start n2 2 "$NEW_BIN" --bootnodes "$BOOT" --min-fee 10000 --min-fee-per-byte 1
wait_until 120 "n2 to answer again" get 2 /tip >/dev/null
TIP="$(height 1)"
wait_until 300 "n2 back at n1's tip" same_at "$TIP" 1 2
bound 2 || fail "n2 lost the key record over a restart"
ok "restarted, the second node is back at the tip (block $TIP) with the same key record"

echo "all passed"

if [[ "${KEEP:-}" == 1 ]]; then
  cat <<EOT

The network stays up, past the height $H, until you press Ctrl-C.
  n1  http://$(rpc 1)   mines, asks 0.001 and 10 base units a byte (the default)
  n2  http://$(rpc 2)   follows, takes whatever the rules allow
  the miner's address   $ADDR
    it is bound to a new key: spend from it with   --privkey ${NEW_KEY}@${ADDR}
    its rewards wait 100 blocks; what can be spent now:   curl -s "http://$(rpc 1)/utxos/${ADDR#0x}?available=true"
  an address with no key record signs with its old key as before; fund one from the miner's to try that.
  the folder, with each node's log:   $RUN
EOT
  FAILED=1   # (keeps the folder when the script stops)
  while kill -0 "${PID[n1]}" 2>/dev/null; do sleep 5; done
fi

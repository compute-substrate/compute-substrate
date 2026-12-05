#!/usr/bin/env bash
# Replays the network from its first block with two builds of the node, and compares the state
# each one reaches. Used before a rule change: the new build, with no height set, must reach
# exactly the state of the build the network runs today.
#
# Put this script in a folder of its own with three files beside it:
#   csd-old       the node the network runs today
#   csd-new       the build to check
#   genesis.bin   the network's first block
# Then:
#   bash replay.sh start     starts both nodes and a watcher, and returns at once
#   bash replay.sh status    how far they are, and the result once there is one
#   bash replay.sh stop      stops everything
#
# Both nodes only download and check; they are given other ports than a node already running
# here, and they write no log. Everything keeps running if this terminal closes. The watcher
# stops both nodes the moment they are level with the network, and by itself if the disk gets
# short. It needs about 4 GB; it refuses to start with under NEED_GB (8) free.
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
OLD="$DIR/csd-old"; NEW="$DIR/csd-new"; GEN="$DIR/genesis.bin"
REF="${REF:-https://csd.aon.network/tip}"     # where the network's height is read
NEED_GB="${NEED_GB:-8}"; PO="${PO:-8791}"; PN="${PN:-8792}"
BOOT="${BOOT:-/ip4/158.69.116.36/tcp/17999/p2p/12D3KooWHKcjL8M5snr3GniC8xRtGJGbGhPSdGiqtZNRz6UFj1t3,/ip4/145.239.0.111/tcp/17999/p2p/12D3KooWFsHa5ifqK45Fjd8cYnDkVDN8R8MfjfiETNpEqnbGAEez,/ip4/151.240.121.186/tcp/17999/p2p/12D3KooWBYmcJxnc9J8uSYodQ6fwT98XAt53HGwRjzcdBEKekAJE,/ip4/148.251.85.178/tcp/17999/p2p/12D3KooWJvMBL9rXcWwbrduDMk6Kh7MJEuKkyKhNDwwNPiN673vr}"

height_at() { curl -s -m 8 "$1" 2>/dev/null | grep -o '"height":[0-9]*' | head -1 | cut -d: -f2; }
free_gb() { df --output=avail -BG "$DIR" | tail -1 | tr -dc 0-9; }
up() { [ -f "$DIR/$1.pid" ] && kill -0 "$(cat "$DIR/$1.pid")" 2>/dev/null; }
start_node() { # name binary rpc-port p2p-port
  nohup "$2" node --datadir "$DIR/$1" --rpc "127.0.0.1:$3" --genesis "$GEN" \
    --p2p-listen "/ip4/127.0.0.1/tcp/$((10200 + $3))" --bootnodes "$BOOT" >/dev/null 2>&1 &
  echo $! > "$DIR/$1.pid"
}
start_both() { start_node old "$OLD" "$PO"; start_node new "$NEW" "$PN"; }
stop_both() {
  local pids=""
  for n in old new; do up $n && pids="$pids $(cat "$DIR/$n.pid")"; done
  [ -n "$pids" ] && kill $pids 2>/dev/null
  for n in old new; do while up $n; do sleep 1; done; rm -f "$DIR/$n.pid"; done
}
say() { echo "$(date -u +'%H:%M') $*"; }

watch_them() {
  while :; do
    sleep "${EVERY:-60}"
    local free ho hn hr; free="$(free_gb)"
    if [ "${free:-0}" -lt 2 ]; then say "under 2 GB free: both stopped, nothing compared"; stop_both; exit 1; fi
    if ! up old || ! up new; then say "a node stopped by itself (old: $(up old && echo up || echo DOWN), new: $(up new && echo up || echo DOWN)): nothing compared"; stop_both; exit 1; fi
    ho="$(height_at "http://127.0.0.1:$PO/tip")"; hn="$(height_at "http://127.0.0.1:$PN/tip")"; hr="$(height_at "$REF")"
    say "old ${ho:-?}   new ${hn:-?}   network ${hr:-?}   free ${free}G"
    [ -n "$ho" ] && [ -n "$hr" ] && [ "$ho" = "$hn" ] && [ "$ho" -ge "$hr" ] || continue
    stop_both
    local a b
    a="$("$OLD" fingerprint --datadir "$DIR/old" 2>&1)"; b="$("$NEW" fingerprint --datadir "$DIR/new" 2>&1)"
    if [ "${a%% *}" != "${b%% *}" ]; then
      say "a block landed between the two stops (${a%% *}, ${b%% *}): starting both again"
      start_both; continue
    fi
    { echo "old build  $a"; echo "new build  $b"
      if [ "$a" = "$b" ]; then echo "RESULT: THE SAME STATE"; else echo "RESULT: DIFFERENT STATE AT THE SAME HEIGHT"; fi
    } | tee "$DIR/result.txt"
    exit 0
  done
}

case "${1:-}" in
  start)
    for f in "$OLD" "$NEW" "$GEN"; do [ -e "$f" ] || { echo "missing: $f"; exit 2; }; done
    chmod +x "$OLD" "$NEW"
    if up old || up new; then echo "already running: bash replay.sh status"; exit 2; fi
    free="$(free_gb)"; [ "${free:-0}" -ge "$NEED_GB" ] || { echo "only ${free}G free in $DIR; this wants $NEED_GB. Nothing started."; exit 2; }
    [ -n "$(height_at "$REF")" ] || { echo "cannot read the network's height from $REF. Nothing started. (Set REF to a node's /tip.)"; exit 2; }
    rm -rf "$DIR/old" "$DIR/new" "$DIR/result.txt" "$DIR/progress.txt"
    start_both
    nohup bash "$0" watch >> "$DIR/progress.txt" 2>&1 &
    echo $! > "$DIR/watch.pid"
    echo "started, ${free}G free. Look with: bash replay.sh status" ;;
  watch) watch_them ;;
  status)
    if [ -f "$DIR/result.txt" ]; then cat "$DIR/result.txt"
    else tail -n 6 "$DIR/progress.txt" 2>/dev/null; up old && up new && echo "(still going)" || echo "(not running)"; fi ;;
  stop)
    [ -f "$DIR/watch.pid" ] && kill "$(cat "$DIR/watch.pid")" 2>/dev/null; rm -f "$DIR/watch.pid"
    stop_both; echo "stopped" ;;
  *) sed -n 2,17p "$0" ;;
esac

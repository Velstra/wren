#!/usr/bin/env bash
# OSPF graceful restart (RFC 3623) on a LAN of three Wren routers. Self-contained and
# rootless: throwaway namespaces, nothing of the host is touched.
#
# Topology: A, B and C on one bridge, 10.0.0.1 to 10.0.0.3, area 0, each with a stub
# network 10.99.N.0/24. A restarts gracefully. In the phases dr, backup and other it is
# the designated router, its backup, or neither.
#
# Checks, for each phase:
#   * nobody elects another designated router or backup while A is away or returns, and A
#     takes the role again that the others still give it;
#   * B and C, where they were adjacent with A, stop helping because A is back, long
#     before the grace period of 60 s is over.
# How often B and C touched their routes is printed.
#
# Usage:  bash scripts/ospf-graceful-restart-lan-smoke.sh
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=scripts/lib/smoke.sh
source "$REPO/scripts/lib/smoke.sh"
WREN="$REPO/target/debug/wren"

if [[ ! -x "$WREN" ]]; then
  echo "building wren (debug) ..."
  (cd "$REPO" && cargo build -p wren-daemon)
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

write_conf() {  # <phase> <a|b|c> <number> <priority>
  cat >"$WORK/$1_$2.toml" <<EOF
router-id = "192.0.2.$3"
[ospf]
enabled            = true
network-type       = "broadcast"
area               = "0.0.0.0"
interfaces         = ["lan0", "stub0"]
passive-interfaces = ["stub0"]
router-priority    = $4
hello-interval     = 1
dead-interval      = 4
graceful-restart        = true
graceful-restart-period = 60
EOF
}
#               priorities of A, B and C
for phase in    "dr 9 5 1"  "backup 5 9 1"  "other 1 9 5"; do
  read -r name a b c <<<"$phase"
  write_conf "$name" a 1 "$a"; write_conf "$name" b 2 "$b"; write_conf "$name" c 3 "$c"
done

export WREN WORK
smoke_ns --timeout 240 bash -c '
  set -e
  ip link add br0 type bridge; ip link set br0 up
  declare -A NS
  n=0
  for r in a b c; do
    n=$((n+1))
    setsid unshare -n -- sleep 230 & NS[$r]=$!
    sleep 0.3
    ip link add p-$r type veth peer name lan0 netns ${NS[$r]}
    ip link set p-$r master br0 up
    in="nsenter -t ${NS[$r]} -n"
    $in ip link set lo up
    $in ip addr add 10.0.0.$n/24 dev lan0; $in ip link set lan0 up
    $in ip link add stub0 type dummy; $in ip addr add 10.99.$n.1/24 dev stub0; $in ip link set stub0 up
  done
  start() {  # <phase> <router> <log>
    RUST_LOG=wren=info nsenter -t ${NS[$2]} -n "$WREN" --config "$WORK/$1_$2.toml" --backend kernel \
      --socket "$WORK/$1_$2.sock" >"$WORK/$1_$3.log" 2>&1 &
  }
  has() { nsenter -t ${NS[$1]} -n ip route show 10.99.$2.0/24 | grep -q "proto ospf"; }
  complete() { has a 2 && has a 3 && has b 1 && has b 3 && has c 1 && has c 2; }
  within() {  # <seconds> <command...>
    local i=$(( $1 * 4 )); shift
    while (( i-- > 0 )); do if "$@"; then return 0; fi; sleep 0.25; done
    return 1
  }
  helped() { ! grep -q "entering helper mode" "$1" || grep -q "exiting helper mode" "$1"; }
  for tag in dr backup other; do
    start $tag b b; start $tag c c; start $tag a a
    if within 30 complete; then echo ok; else echo no; fi >"$WORK/$tag.up"
    sleep 6
    for r in b c; do
      nsenter -t ${NS[$r]} -n ip monitor route >"$WORK/$tag.monitor-$r" &
      wc -l <"$WORK/${tag}_$r.log" >"$WORK/$tag.lines-$r"
    done
    for r in a b c; do "$WREN" --socket "$WORK/${tag}_$r.sock" show ospf interfaces; done >"$WORK/$tag.before"
    pkill -INT -f "$WORK/${tag}_a.sock"
    sleep 6
    start $tag a a2
    within 25 helped "$WORK/${tag}_b.log" || true
    within 5 helped "$WORK/${tag}_c.log" || true
    sleep 4
    for r in a b c; do "$WREN" --socket "$WORK/${tag}_$r.sock" show ospf interfaces; done >"$WORK/$tag.after"
    if complete; then echo ok; else echo no; fi >"$WORK/$tag.complete"
    pkill -f "$WORK/${tag}_[abc].sock" || true
    pkill -f "ip monitor route" || true
    sleep 1
    for r in a b c; do nsenter -t ${NS[$r]} -n ip route flush proto ospf 2>/dev/null || true; done
  done
  kill ${NS[@]} 2>/dev/null || true
'

ok=1
fail() { echo "FAIL: $*"; ok=0; }
plain() { sed -r 's/\x1b\[[0-9;]*m//g' "$@"; }
for tag in dr backup other; do
  echo "=== $tag ==="
  grep lan0 "$WORK/$tag.before" || true
  [[ "$(cat "$WORK/$tag.up")" == ok ]] || { fail "$tag: the LAN never converged"; continue; }
  roles() { grep '^lan0' "$1" | grep -o 'dr [0-9.]* bdr [0-9.]*' | sort -u; }
  [[ "$(roles "$WORK/$tag.before" | wc -l)" == 1 ]] || fail "$tag: no agreement on the roles before the restart"
  [[ "$(roles "$WORK/$tag.after")" == "$(roles "$WORK/$tag.before")" ]] \
    || { fail "$tag: other roles after the restart:"; grep lan0 "$WORK/$tag.after"; }
  for r in b c; do
    log="$(plain "$WORK/${tag}_$r.log" | tail -n "+$(( $(cat "$WORK/$tag.lines-$r") + 1 ))" | sed '/shutting down/,$d')"
    if grep "DR election" <<<"$log"; then fail "$tag: ${r^} held another election"; fi
    grep -q "entering helper mode" <<<"$log" || fail "$tag: ${r^} never helped"
    grep -q "neighbour restart complete" <<<"$log" || fail "$tag: ${r^} did not see the return of A"
    if grep -q "grace period expired" <<<"$log"; then fail "$tag: ${r^} helped until the grace period was over"; fi
    echo "route changes at ${r^}: $(grep -c "10\.99\." "$WORK/$tag.monitor-$r" || true)"
  done
  [[ "$(cat "$WORK/$tag.complete")" == ok ]] || fail "$tag: routes are missing after the restart"
done
if (( ! ok )); then
  for f in "$WORK"/*.log; do echo "--- ${f##*/} ---"; plain "$f" | tail -25; done
  exit 1
fi
echo "ospf graceful restart on a LAN smoke test: OK"

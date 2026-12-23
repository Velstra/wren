#!/usr/bin/env bash
# OSPF graceful restart (RFC 3623) smoke test — a restarting router floods a Grace-LSA so
# its neighbour acts as a helper and keeps forwarding through the restart, instead of
# tearing the adjacency down on the dead interval and flapping the route. Self-contained,
# rootless.
#
# Like the other ospf-*-smoke.sh scripts it runs inside throwaway `unshare -Urn`
# namespaces and never touches the host's interfaces or uplink.
#
# Topology: A (10.0.0.1) <--OSPF point-to-point--> B (10.0.0.2) over a veth, area 0. A
# also owns a passive stub network 10.99.0.0/24 (a dummy interface), which it advertises,
# so B installs a route to 10.99.0.0/24 via A. The timers are deliberately fast —
# hello 1 s, dead 4 s — so a neighbour that goes silent is normally dropped within 4 s.
#
# A restart = SIGINT the A daemon (wren's *planned/graceful* shutdown) and leave it down
# past the dead interval. The observable is B's OSPF adjacency to A over an 8 s window
# (two dead intervals) after A is stopped, plus B's route to A's stub 10.99.0.0/24:
#   * phase gr   — A runs `graceful-restart = true`: on shutdown it floods a Grace-LSA
#     (grace period 30 s). B enters helper mode and HOLDS the adjacency for the whole
#     window (no inactivity teardown), so the route to 10.99.0.0/24 stays installed.
#     Then A starts again, within the grace period. Its first Hellos do not list B, but B
#     keeps the route until the adjacency is Full again: no route change at B from before
#     the shutdown until after the restart, and no lost packet of a ping every 100 ms.
#   * phase nogr — A runs without graceful restart: shutdown floods no Grace-LSA, so B
#     expires A on the 4 s dead interval and tears the adjacency down.
# The discriminator is B's "OSPF neighbour dead (inactivity)" event: absent under GR
# (the helper suppresses it), present without GR.
#
#   * phases lan-dr and lan-backup — as gr, on a broadcast link, where A is the designated
#     router and the backup.
#
# Usage:  bash scripts/ospf-graceful-restart-smoke.sh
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

# The router IDs are not the addresses: on a LAN a neighbour is known by its address, a
# Grace-LSA by its router ID, and to mix them up would go unnoticed.
write_a() {  # $1 = extra ospf lines, $2 = tag, $3 = network type
  cat >"$WORK/a_$2.toml" <<EOF
router-id = "192.0.2.1"
[ospf]
enabled            = true
network-type       = "${3:-point-to-point}"
area               = "0.0.0.0"
interfaces         = ["veth0", "dummy0"]
passive-interfaces = ["dummy0"]
hello-interval     = 1
dead-interval      = 4
$1
EOF
}
write_b() {  # $1 = tag, $2 = network type, $3 = extra ospf line
  cat >"$WORK/b_$1.toml" <<EOF
router-id = "192.0.2.2"
[ospf]
enabled        = true
network-type   = "${2:-point-to-point}"
area           = "0.0.0.0"
interfaces     = ["veth1"]
hello-interval = 1
dead-interval  = 4
${3:-}
EOF
}
gr='graceful-restart        = true
graceful-restart-period = 30'
write_a "$gr" gr;                                    write_b gr
write_a "$gr"$'\nrouter-priority = 9' lan-dr broadcast;     write_b lan-dr broadcast
write_a "$gr" lan-backup broadcast;                  write_b lan-backup broadcast 'router-priority = 9'
write_a '' nogr;                                     write_b nogr

export WREN WORK
smoke_ns --timeout 240 bash -c '
  set -e
  ip link set lo up
  setsid unshare -n -- sleep 230 & BPID=$!
  sleep 0.3
  ip link add veth0 type veth peer name veth1
  ip link set veth1 netns $BPID
  ip addr add 10.0.0.1/24 dev veth0; ip link set veth0 up
  ip link add dummy0 type dummy; ip addr add 10.99.0.1/24 dev dummy0; ip link set dummy0 up
  nsenter -t $BPID -n ip addr add 10.0.0.2/24 dev veth1
  nsenter -t $BPID -n ip link set veth1 up
  nsenter -t $BPID -n ip link set lo up

  run_phase() {
    tag="$1"
    # B (the helper) runs the whole phase; A is (re)started per phase.
    RUST_LOG=wren=info nsenter -t $BPID -n "$WREN" --config "$WORK/b_$tag.toml" --backend kernel --socket "$WORK/b_$tag.sock" >"$WORK/b_$tag.log" 2>&1 &
    BW=$!
    RUST_LOG=wren=info "$WREN" --config "$WORK/a_$tag.toml" --backend kernel --socket "$WORK/a_$tag.sock" >"$WORK/a_$tag.log" 2>&1 &

    # Wait (up to ~30s) for B to install the route to A`s stub 10.99.0.0/24.
    up=0
    for _ in $(seq 1 60); do
      if nsenter -t $BPID -n ip route show 10.99.0.0/24 | grep -q "proto ospf"; then up=1; break; fi
      sleep 0.5
    done
    echo "phase $tag: route-installed=$up" >>"$WORK/summary.txt"
    if [[ $up -ne 1 ]]; then pkill -f "$WORK/a_$tag.sock" 2>/dev/null || true; kill $BW 2>/dev/null || true; return; fi

    nsenter -t $BPID -n ip monitor route >"$WORK/monitor_$tag.txt" & MON=$!
    nsenter -t $BPID -n ping -D -n -i 0.1 10.99.0.1 >"$WORK/ping_$tag.txt" & PING=$!
    sleep 0.5

    # Stop A with SIGINT (wren`s graceful shutdown) and leave it down; sample B`s route
    # for 8s. On graceful shutdown A floods its Grace-LSA (when GR is enabled) before exit.
    pkill -INT -f "$WORK/a_$tag.sock" 2>/dev/null || true
    missing=0; samples=0
    for _ in $(seq 1 16); do   # 16 x 0.5s = 8s = 2 dead intervals
      samples=$((samples+1))
      if ! nsenter -t $BPID -n ip route show 10.99.0.0/24 | grep -q "proto ospf"; then
        missing=$((missing+1))
      fi
      sleep 0.5
    done
    echo "phase $tag: missing=$missing/$samples" >>"$WORK/summary.txt"

    if [[ "$tag" != nogr ]]; then
      RUST_LOG=wren=info "$WREN" --config "$WORK/a_$tag.toml" --backend kernel --socket "$WORK/a_$tag.sock" >"$WORK/a_${tag}2.log" 2>&1 &
      back=0
      for _ in $(seq 1 40); do   # up to 20 s, the grace period is 30 s
        if grep -q "neighbour restart complete" "$WORK/b_$tag.log"; then back=1; break; fi
        sleep 0.5
      done
      sleep 2
      echo "phase $tag: back=$back" >>"$WORK/summary.txt"
      pkill -KILL -f "$WORK/a_$tag.sock" 2>/dev/null || true
    fi
    kill -INT $PING; wait $PING || true
    kill $MON
    kill $BW 2>/dev/null || true
    nsenter -t $BPID -n ip route flush proto ospf 2>/dev/null || true
    sleep 0.5
  }

  run_phase gr
  run_phase lan-dr
  run_phase lan-backup
  run_phase nogr
  kill $BPID 2>/dev/null || true
'

echo "=== summary ==="
cat "$WORK/summary.txt" 2>/dev/null || { echo "FAIL: no summary produced"; exit 1; }
ok=1
fail() { echo "FAIL: $*"; ok=0; }
get() { grep "phase $1: $2=" "$WORK/summary.txt" | sed "s/.*$2=//"; }
plain() { sed -r 's/\x1b\[[0-9;]*m//g' "$1"; }
for tag in gr lan-dr lan-backup; do
  echo "=== B helper log ($tag) ==="
  log="$(plain "$WORK/b_$tag.log")"
  grep -i "graceful-restart helper" <<<"$log" || echo "(no helper log)"
  [[ "$(get "$tag" route-installed)" == 1 ]] || { fail "$tag: the stub route was never installed"; continue; }
  # B enters helper mode on the Grace-LSA...
  grep -q "entering helper mode" <<<"$log" || fail "$tag: B never entered graceful-restart helper mode"
  # ...holds the adjacency (no inactivity teardown of A during the window)...
  if grep -q "neighbour dead (inactivity).*neighbor=10.0.0.1\|neighbour dead (inactivity).*neighbor=192.0.2.1" <<<"$log"; then
    fail "$tag: graceful restart still tore the adjacency down (inactivity) — helper did not hold"
  fi
  # ...and so the route to A's stub stays installed the whole 8s window.
  [[ "$(get "$tag" missing)" == 0/* ]] || fail "$tag: graceful restart flapped the route ($(get "$tag" missing) samples missing)"
  # A is back within the grace period: nothing changed at B, and nothing got lost.
  [[ "$(get "$tag" back)" == 1 ]] || fail "$tag: B did not see the end of the restart"
  if grep -q "10.99.0.0/24" "$WORK/monitor_$tag.txt"; then
    fail "$tag: B changed the route during the graceful restart:"; cat "$WORK/monitor_$tag.txt"
  fi
  grep -q " 0% packet loss" "$WORK/ping_$tag.txt" \
    || { fail "$tag: packets got lost during the graceful restart"; tail -3 "$WORK/ping_$tag.txt"; }
done
b_nogr="$(plain "$WORK/b_nogr.log")"
[[ "$(get nogr route-installed)" == 1 ]] || fail "nogr: the stub route was never installed"

# Control phase: without a Grace-LSA, B expires A on the dead interval — the discriminator.
grep -q "neighbour dead (inactivity).*neighbor=192.0.2.1" <<<"$b_nogr" \
  || { echo "FAIL: control (no GR) did not expire the adjacency — test not discriminating"; ok=0; }
# And the control must NOT have entered helper mode (no Grace-LSA was sent).
if grep -q "entering helper mode" <<<"$b_nogr"; then
  echo "FAIL: control (no GR) entered helper mode despite no Grace-LSA"; ok=0
fi

if [[ $ok -ne 1 ]]; then
  for f in "$WORK"/[ab]_*.log; do echo "--- ${f##*/} ---"; plain "$f" | tail -20; done
fi
[[ $ok -eq 1 ]] || exit 1
echo "ospf graceful restart (RFC 3623) smoke test: OK"

#!/usr/bin/env bash
# Link down smoke test — traffic moves to the other path at once when a link goes down,
# instead of after the protocol's dead, hold or route timeout. Self-contained, rootless:
# runs inside throwaway namespaces (`smoke_ns`) and never touches the host.
#
#   A ----- direct ----- B        A pings B's address on lan0 every 20 ms, from its own
#    \                  /         address on lan0. Each router runs one protocol.
#     `------ C ------'
#
# Every protocol is checked on its own, all at the same time.
#
# Checks:
#   * the direct link is set down on A (B loses the carrier), later on B (A loses it):
#     traffic is interrupted for less than a second each time;
#   * the link comes back: the direct path is used again, without waiting for old timers;
#   * B's lan0, an interface without neighbours, goes down and comes back: A loses its
#     network and learns it again. It is passive for OSPFv2, and redistributed as a
#     connected network for BGP.
#   * a graceful restart of B does not keep its routes when the link goes down (BGP, OSPFv2).
#
# Usage:  bash scripts/link-down-smoke.sh [PROTOCOL...]
#         (default: rip ripng ospf ospf3 babel isis bgp)
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=scripts/lib/smoke.sh
source "$REPO/scripts/lib/smoke.sh"
WREN="$REPO/target/debug/wren"

if [[ ! -x "$WREN" ]]; then
  echo "building wren (debug) ..."
  (cd "$REPO" && cargo build -p wren-daemon)
fi

PROTOCOLS="${*:-rip ripng ospf ospf3 babel isis bgp}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

config() { # config PROTOCOL NODE LINK... — the node's links besides lan0
  local p=$1 n=$2 link
  shift 2
  printf 'router-id = "10.0.0.%s"\n[%s]\nenabled = true\n' "$n" "$p"
  case $p in
    bgp)
      printf 'local-as = 6500%s\nebgp-require-policy = false\nredistribute = ["connected"]\n' "$n"
      for link in "$@"; do
        printf '[[bgp.neighbor]]\naddress = "%s"\nremote-as = 6500%s\n' "${link#*=}" "${link: -1}"
      done
      # RIP finds the network of lan0, for BGP to redistribute.
      printf '[rip]\nenabled = true\ninterfaces = ["lan0"]\n'
      return
      ;;
    ospf) printf 'network-type = "point-to-point"\npassive-interfaces = ["lan0"]\ngraceful-restart = true\n' ;;
    ospf3) printf 'network-type = "point-to-point"\n' ;;
    isis) printf 'network-type = "point-to-point"\n' ;;
  esac
  printf 'interfaces = ["lan0"'
  for link in "$@"; do printf ', "%s"' "${link%%=*}"; done
  printf ']\n'
}

INNER="$WORK/inner.sh"
cat >"$INNER" <<'INNER'
set -euo pipefail
LIMIT=1000
bad=0
pass() { echo "OK: $*"; }
fail() { echo "FAIL: $*"; bad=1; }
a() { "$WREN" --socket "$WORK/1.sock" "$@"; }
in_b() { nsenter -t "$BPID" -n "$@"; }
in_c() { nsenter -t "$CPID" -n "$@"; }
if [[ $PROTOCOL == ripng || $PROTOCOL == ospf3 ]]; then
  NET=2001:db8:2::/64 TARGET=2001:db8:2::1 SOURCE=2001:db8:1::1 IP="ip -6"
else
  NET=10.99.2.0/24 TARGET=10.99.2.1 SOURCE=10.99.1.1 IP="ip -4"
fi
via() { $IP route show "$NET" | grep -q "dev $1"; }
gone() { ! $IP route show "$NET" | grep -q .; }
await() { # await WHAT SECONDS COMMAND...
  local what=$1 limit=$2 t0; shift 2
  t0=$(smoke_now_ms)
  while (($(smoke_now_ms) - t0 <= limit * 1000)); do
    if "$@"; then pass "$what after $(($(smoke_now_ms) - t0)) ms"; return; fi
    sleep 0.02
  done
  fail "$what: not within $limit s"
}
outage() { # outage WHAT COMMAND... — how long does it interrupt the traffic?
  local what=$1 gap ping; shift
  LC_ALL=C ping -n -D -i 0.02 -w 6 -I "$SOURCE" "$TARGET" >"$WORK/ping" 2>&1 &
  ping=$!
  sleep 1
  "$@"
  wait "$ping" || true
  # The longest time without a reply, up to the end.
  gap=$(awk -F'[][]' -v end="$(date +%s.%N)" '
    /bytes from/ { if (last && $2 - last > max) max = $2 - last; last = $2 }
    END { if (end - last > max) max = end - last; printf "%d", max * 1000 }' "$WORK/ping")
  if ((gap < LIMIT)); then pass "$what: no reply for $gap ms"; else fail "$what: no reply for $gap ms"; fi
}
setup() { # setup NODE — common settings, in its namespace
  sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 \
    net.ipv6.conf.all.accept_dad=0 net.ipv6.conf.default.accept_dad=0 \
    net.ipv6.conf.all.keep_addr_on_down=1 net.ipv6.conf.default.keep_addr_on_down=1
  ip link set lo up
  ip link add lan0 type dummy
  ip link set lan0 up
  ip addr add "10.99.$1.1/24" dev lan0
  ip addr add "2001:db8:$1::1/64" dev lan0
}
export -f setup

unshare -n -- sleep 300 & BPID=$!
unshare -n -- sleep 300 & CPID=$!
sleep 0.3
setup 1; in_b bash -c "setup 2"; in_c bash -c "setup 3"
ip link add ab type veth peer name ba
ip link add ac type veth peer name ca
ip link set ba netns "$BPID"; ip link set ca netns "$CPID"
in_b ip link add bc type veth peer name cb
in_b ip link set cb netns "$CPID"
ip link set ab up; ip link set ac up
in_b ip link set ba up; in_b ip link set bc up; in_c ip link set ca up; in_c ip link set cb up
ip addr add 10.1.2.1/24 dev ab; in_b ip addr add 10.1.2.2/24 dev ba
ip addr add 10.1.3.1/24 dev ac; in_c ip addr add 10.1.3.3/24 dev ca
in_b ip addr add 10.2.3.2/24 dev bc; in_c ip addr add 10.2.3.3/24 dev cb

export NO_COLOR=1 RUST_LOG=${RUST_LOG:-info}
start() { "$@" >"$WORK/$node.log" 2>&1 & }
node=1; start "$WREN" -c "$WORK/1.toml" --backend kernel --socket "$WORK/1.sock"
node=2; start nsenter -t "$BPID" -n "$WREN" -c "$WORK/2.toml" --backend kernel --socket "$WORK/2.sock"; B=$!
node=3; start in_c "$WREN" -c "$WORK/3.toml" --backend kernel --socket "$WORK/3.sock"

ready() { via ab && ping -n -q -c 1 -W 1 -I "$SOURCE" "$TARGET" >/dev/null 2>&1; }
await "the direct path is used" 60 ready
# The other path has to be known, too, before the first link is taken away. For the
# distance vector protocols it is not kept.
sleep 12

outage "the direct link is set down" ip link set ab down
if via ac; then pass "the other path is used"; else fail "not the other path"; $IP route show "$NET"; fi
ip link set ab up
await "the direct path is back" 30 ready
sleep 12
outage "the direct link loses its carrier" in_b ip link set ba down
if via ac; then pass "the other path is used"; else fail "not the other path"; $IP route show "$NET"; fi
outage "the direct link returns" in_b ip link set ba up
await "the direct path is back" 30 ready

sleep 2
# With BGP, only what B itself does is judged here, not how A and C sort out the paths
# that they have from each other.
if [[ $PROTOCOL == bgp ]]; then ip link set ac down; sleep 1; fi
in_b ip link set lan0 down
await "the network of the closed interface is gone" 2 gone
in_b ip link set lan0 up
await "it is back" 10 ready
# A graceful restart keeps the routes, but not when the link goes down as well.
if [[ $PROTOCOL == bgp || $PROTOCOL == ospf ]]; then
  # BGP restarts gracefully after a crash, OSPF when it is stopped.
  if [[ $PROTOCOL == bgp ]]; then kill -KILL "$B"; else kill -TERM "$B"; fi
  sleep 2
  if via ab; then pass "A keeps the routes while B restarts"; else fail "A does not help B restart"; fi
  in_b ip link set ba down
  not_direct() { ! via ab; }
  await "A gives them up when the link goes down" 1 not_direct
fi
if ((bad)); then
  a show "$PROTOCOL" || true
  $IP route
  for node in 1 2 3; do echo "--- $node"; tail -n 60 "$WORK/$node.log"; done
fi
exit "$bad"
INNER

export WREN
run() { # run DIRECTORY PROTOCOL
  export WORK=$1 PROTOCOL=$2
  mkdir "$WORK"
  config "$2" 1 ab=10.1.2.2 ac=10.1.3.3 >"$WORK/1.toml"
  config "$2" 2 ba=10.1.2.1 bc=10.2.3.3 >"$WORK/2.toml"
  config "$2" 3 ca=10.1.3.1 cb=10.2.3.2 >"$WORK/3.toml"
  smoke_ns --timeout 240 bash "$INNER"
}
status=0
declare -A runs
for p in $PROTOCOLS; do
  run "$WORK/$p" "$p" >"$WORK/$p.out" 2>&1 &
  runs[$p]=$!
done
for p in $PROTOCOLS; do
  wait "${runs[$p]}" || status=1
  echo "##### $p"
  cat "$WORK/$p.out"
done
((status == 0)) || { echo "link down smoke test: FAIL"; exit 1; }
echo "link down smoke test: OK"

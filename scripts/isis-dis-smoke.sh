#!/usr/bin/env bash
# A change of the Designated IS on an IS-IS LAN does not interrupt the traffic between
# the other routers. Self-contained, rootless.
#
# Like the other smoke scripts it runs inside throwaway `unshare -Urn` namespaces
# and never touches the host's interfaces or uplink. IS-IS uses an AF_PACKET
# (802.2 LLC) socket per interface, which needs CAP_NET_RAW — held by the
# netns-root inside `unshare -Urn`.
#
# Topology: routers 1, 2 and 3 on one LAN (a bridge), 10.0.0.N/24. Each has
# 10.254.0.N/32 on a dummy interface. Router 3 has the highest priority, then 2.
#
# At level 1 and at level 2, router 1 pings the dummy of router 2, over a route of
# IS-IS, ten times a second while
#   * the DIS (router 3) dies without a word;
#   * it comes back and takes the role from router 2;
#   * it gives the role up: it restarts with the lowest priority.
# Replies must never be missing for longer than LIMIT_MS.
#
# Usage:  [HELLO=seconds] [LIMIT_MS=ms] [DIS_CASES="dies comes resigns"] \
#           bash scripts/isis-dis-smoke.sh [l1|l2]...
# DIS_CASES picks from the three above; each builds on the one before.
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=scripts/lib/smoke.sh
source "$REPO/scripts/lib/smoke.sh"
WREN="${WREN:-$REPO/target/debug/wren}"

if [[ ! -x "$WREN" ]]; then
  echo "building wren (debug) ..."
  (cd "$REPO" && cargo build -p wren-daemon)
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

export HELLO="${HELLO:-3}" LIMIT_MS="${LIMIT_MS:-1000}" DIS_CASES="${DIS_CASES:-dies comes resigns}" WREN WORK

# config N LEVEL PRIORITY
config() {
  cat <<CONF
router-id = "10.254.0.$1"
[isis]
enabled = true
interfaces = ["lan", "dummy0"]
system-id = "0000.0000.000$1"
area = "49.0001"
level = "$2"
priority = $3
hello-interval = $HELLO
CONF
}

run_level() {
  smoke_ns bash -c '
    set -euo pipefail
    level=$1
    sysctl -qw net.ipv6.conf.all.disable_ipv6=1
    ip link add br0 type bridge; ip link set br0 up
    NS=("")
    for n in 1 2 3; do
      setsid unshare -n -- sleep 600 & NS+=($!)
    done
    smoke_wait_netns "${NS[@]:1}"
    in_r() { local n=$1; shift; nsenter -t "${NS[$n]}" -n "$@"; }
    for n in 1 2 3; do
      ip link add port$n type veth peer name lan netns "${NS[$n]}"
      ip link set port$n master br0 up
      in_r $n ip link set lo up
      in_r $n ip link add dummy0 type dummy
      in_r $n ip addr add 10.254.0.$n/32 dev dummy0
      in_r $n ip addr add 10.0.0.$n/24 dev lan
      in_r $n ip link set dummy0 up; in_r $n ip link set lan up
    done
    sleep 1

    PID=("" "" "" "")
    start() {  # N PRIORITY
      nsenter -t "${NS[$1]}" -n "$WREN" --config "$WORK/$level-$1-$2.toml" --backend kernel \
        --socket "$WORK/$level-$1.sock" >>"$WORK/$level-$1.log" 2>&1 & PID[$1]=$!
    }
    die() { kill -KILL "${PID[$1]}"; wait "${PID[$1]}" 2>/dev/null || true; }
    dis_is() { grep -qF "0000.0000.000$2" <<<"$("$WREN" --socket "$WORK/$level-$1.sock" show isis interfaces | grep "^lan")"; }
    fail() {
      echo "FAIL: $level: $*"
      for n in 1 2 3; do echo "--- router $n"; tail -n 8 "$WORK/$level-$n.log"; done
      in_r 1 ip route; "$WREN" --socket "$WORK/$level-1.sock" show isis interfaces
      exit 1
    }
    within() { local end=$((SECONDS + $1)); shift; until "$@"; do ((SECONDS < end)) || return 1; sleep 0.2; done; }
    answered() { in_r 1 ping -c1 -W1 -I 10.254.0.1 10.254.0.2 >/dev/null 2>&1; }
    all_see() { dis_is 1 $1 && dis_is 2 $1; }

    # longest_gap WHAT NEW-DIS SECONDS COMMAND...: ping while COMMAND takes effect
    bad=0
    longest_gap() {
      local what=$1 dis=$2 secs=$3 gap; shift 3
      in_r 1 ping -n -D -i 0.1 -w $secs -I 10.254.0.1 10.254.0.2 >"$WORK/$level.ping" 2>/dev/null & local p=$!
      sleep 1
      "$@"
      wait $p || true
      gap=$(awk -v end=$secs "
        /bytes from/ { t = substr(\$1, 2) * 1000; if (last && t - last > max) max = t - last; last = t; if (!first) first = t }
        END { left = first + end * 1000 - last; if (left > max) max = left; printf \"%d\", max }" "$WORK/$level.ping")
      echo "$level: $what: longest gap $gap ms"
      all_see $dis || fail "$what: router $dis is not the DIS"
      ((gap <= LIMIT_MS)) || { echo "FAIL: $level: $what: more than $LIMIT_MS ms"; bad=1; }
    }

    start 1 10; start 2 20; start 3 100
    within $((HELLO * 4 + 10)) all_see 3 || fail "router 3 does not become the DIS"
    within $((HELLO * 4 + 10)) answered || fail "no answer from router 2"
    sleep $HELLO
    resign() { die 3; start 3 1; }
    for case in $DIS_CASES; do
      case $case in
        dies) longest_gap "the DIS dies" 2 $((HELLO * 2 + 5)) die 3 ;;
        comes) longest_gap "a better DIS comes" 3 $((HELLO * 3 + 5)) start 3 100 ;;
        resigns) longest_gap "the DIS resigns" 2 $((HELLO * 4 + 6)) resign ;;
      esac
    done
    exit $bad
  ' smoke "$1"
}

(($#)) || set -- l1 l2
runs=()
for level in "$@"; do
  for spec in "1 10" "2 20" "3 100" "3 1"; do
    # shellcheck disable=SC2086 # router number and priority
    set -- $spec
    config "$1" "$level" "$2" >"$WORK/$level-$1-$2.toml"
  done
  run_level "$level" & runs+=($!)
done
status=0
for run in "${runs[@]}"; do wait "$run" || status=1; done
((status == 0)) || exit 1
echo "isis DIS change smoke test: OK"

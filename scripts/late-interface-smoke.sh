#!/usr/bin/env bash
# Late interface smoke test — the protocols start on interfaces that appear after the
# daemon, get their address later still, or are deleted and created again. Self-contained,
# rootless: runs inside throwaway namespaces (`smoke_ns`) and never touches the host.
#
# Routers A and B are started before the link between them exists. B has one static route
# per address family and redistributes it into every IGP; A dials B at a link-local BGP
# address that names the missing interface.
#
# Every protocol is checked on its own, all at the same time.
#
# Checks:
#   * `wren check` accepts A's file and warns about the missing interface; without a protocol
#     on it, or once it exists, there is no warning;
#   * while the interface is missing, the daemon runs, answers and has warned once, not
#     once per attempt;
#   * the link appears, then gets IPv4 addresses 3 s later: the protocol finds its
#     neighbour and learns B's route within LIMIT seconds;
#   * the routes are gone once the link is deleted, and learned again after it was created
#     again (with another ifindex); for BGP the BFD session has to come up as well;
#   * the daemon starts again while the link is down: once it is up, the route is learned.
#
# Usage:  bash scripts/late-interface-smoke.sh [PROTOCOL...]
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

config() { # config NODE INTERFACE PEER-ADDRESS PEER-AS
  local p
  echo "router-id = \"10.0.0.$1\""
  if [[ $1 == 2 ]]; then
    printf '[[static]]\nprefix = "10.91.0.0/16"\nblackhole = true\n'
    printf '[[static]]\nprefix = "2001:db8:91::/48"\nblackhole = true\n'
  fi
  for p in $PROTOCOLS; do
    printf '[%s]\nenabled = true\n' "$p"
    case $p in
      bgp)
        printf 'local-as = 6500%s\nhold-time = 9\nebgp-require-policy = false\n' "$1"
        if [[ $1 == 2 ]]; then printf 'network = ["10.91.0.0/16"]\nnext-hop6 = "fe80::2"\n'; fi
        printf '[[bgp.neighbor]]\naddress = "%s%%%s"\nremote-as = %s\n' "$3" "$2" "$4"
        printf 'bfd = true\nextended-nexthop = true\npassive = %s\n' "$([[ $1 == 2 ]] && echo true || echo false)"
        continue
        ;;
      ospf) printf 'hello-interval = 1\ndead-interval = 4\nnetwork-type = "point-to-point"\n' ;;
      ospf3) printf 'network-type = "point-to-point"\n' ;;
      isis) printf 'hello-interval = 1\nnetwork-type = "point-to-point"\n' ;;
    esac
    printf 'interfaces = ["%s"]\n' "$2"
    if [[ $1 == 2 && $p == ospf3 ]]; then echo 'redistribute-static = true'
    elif [[ $1 == 2 ]]; then echo 'redistribute = ["static"]'; fi
  done
}
INNER="$WORK/inner.sh"
printf 'router-id = "10.0.0.1"\n[rip]\nenabled = false\ninterfaces = ["late0"]\n' >"$WORK/off.toml"
export OFF="$WORK/off.toml"

cat >"$INNER" <<'INNER'
set -euo pipefail
LIMIT=20
# The OSPFv3 Hello interval is 10 s, and it takes up to two.
if [[ $PROTOCOLS == ospf3 ]]; then LIMIT=45; fi
bad=0
pass() { echo "OK: $*"; }
fail() { echo "FAIL: $*"; bad=1; }
a() { "$WREN" --socket "$WORK/a.sock" "$@"; }
in_b() { nsenter -t "$BPID" -n "$@"; }

learned() { # learned PROTOCOL — does A have the neighbour and B's route?
  case $1 in
    rip) a show rip | grep "^10.91.0.0/16 via 10.0.0.2 dev late0" | grep -qv unreachable ;;
    ripng) a show ripng | grep "^2001:db8:91::/48 via fe80::2 dev late0" | grep -qv unreachable ;;
    ospf) a show ospf | grep -qi full && a show routes ospf | grep -q "^10.91.0.0/16 " ;;
    ospf3) a show ospf3 | grep -qi full && a show routes ospf | grep -q "^2001:db8:91::/48 " ;;
    babel) a show babel | grep -q "fe80::2" && a show babel routes | grep -q "10.91.0.0/16 " ;;
    isis) a show isis | grep -qi " up" && a show routes isis | grep -q "^10.91.0.0/16 " ;;
    bgp)
      a show bgp neighbors | grep -q "fe80::2.*Established" && a show bgp | grep -q "10.91.0.0/16 " &&
        a show bfd | grep -q "fe80::2.*Up"
      ;;
  esac
}
await_all() { # await_all WHAT — every protocol learns B's route within LIMIT seconds
  local t0 took p left=$PROTOCOLS next
  t0=$(smoke_now_ms)
  while [[ -n $left ]]; do
    took=$(($(smoke_now_ms) - t0)); next=""
    for p in $left; do
      if learned "$p" >/dev/null 2>&1; then pass "$1: $p after $took ms"; else next+="$p "; fi
    done
    left=$next
    if ((took > LIMIT * 1000)); then break; fi
    sleep 0.1
  done
  for p in $left; do fail "$1: $p did not learn the route within $LIMIT s"; done
}
create_link() {
  # Link-local addresses of our choice, so that BGP can name them.
  ip link add late0 type veth peer name late1
  ip link set late1 netns "$BPID"
  ip link set late0 addrgenmode none; in_b ip link set late1 addrgenmode none
  ip link set late0 up; in_b ip link set late1 up
  ip addr add fe80::1/64 dev late0; in_b ip addr add fe80::2/64 dev late1
  sleep 3
  ip addr add 10.0.0.1/24 dev late0; in_b ip addr add 10.0.0.2/24 dev late1
}

ip link set lo up
unshare -n -- sleep 300 & BPID=$!
sleep 0.3
in_b ip link set lo up

echo "=== check ==="
if "$WREN" -c "$WORK/a.toml" check >"$WORK/check.out" 2>"$WORK/check.err"; then pass "check accepts the file"
else fail "check refuses the file"; cat "$WORK/check.err"; fi
for p in $PROTOCOLS; do
  n=$(grep -c "^warning: \[$p\] interface \"late0\" does not exist" "$WORK/check.err" || true)
  if ((n == 1)); then pass "check warns for $p"; else fail "check has $n warnings for $p"; fi
done
"$WREN" -c "$OFF" check >/dev/null 2>"$WORK/off.err" || fail "check refuses a file with RIP off"
if [[ -s $WORK/off.err ]]; then fail "check warns for a protocol that is off"; cat "$WORK/off.err"; fi

echo "=== start without the interface ==="
export NO_COLOR=1 RUST_LOG=${RUST_LOG:-info}
in_b "$WREN" -c "$WORK/b.toml" --backend kernel --socket "$WORK/b.sock" >"$WORK/b.log" 2>&1 &
peer=$!
"$WREN" -c "$WORK/a.toml" --backend kernel --socket "$WORK/a.sock" >"$WORK/a.log" 2>&1 &
daemon=$!
sleep 4
kill -0 "$daemon" 2>/dev/null || { fail "the daemon exited at startup"; exit 1; }
kill -0 "$peer" 2>/dev/null || { fail "the peer did not start"; cat "$WORK/b.log"; exit 1; }
a show routes >/dev/null || fail "the daemon does not answer"
if grep -E "ERROR|stopped|not started" "$WORK/a.log"; then fail "an engine gave up"; else pass "no engine gave up"; fi
n=$(grep -c "WARN.*interface.*late0" "$WORK/a.log" || true)
want=$(wc -w <<<"$PROTOCOLS")
if ((n == want)); then pass "one warning per protocol"; else fail "$n warnings for $want protocols"; fi

echo "=== the link appears ==="
create_link
await_all "late link"
"$WREN" -c "$WORK/a.toml" check >/dev/null 2>"$WORK/check.err" || fail "check refuses the file"
if [[ -s $WORK/check.err ]]; then fail "check still warns"; cat "$WORK/check.err"; fi

echo "=== the link is deleted and created again ==="
ip link del late0
for p in $PROTOCOLS; do
  for _ in $(seq 1 150); do learned "$p" >/dev/null 2>&1 || continue 2; sleep 0.1; done
  fail "$p keeps the route over a deleted link"
done
create_link
await_all "link created again"
sleep 2
for p in $PROTOCOLS; do
  learned "$p" >/dev/null 2>&1 || fail "$p lost the route again"
done

echo "=== the link is down at the start ==="
kill -INT "$daemon"
wait "$daemon" || fail "the daemon did not end cleanly"
ip link set late0 down
cp "$WORK/a.log" "$WORK/a1.log"
"$WREN" -c "$WORK/a.toml" --backend kernel --socket "$WORK/a.sock" >"$WORK/a.log" 2>&1 &
daemon=$!
sleep 4
kill -0 "$daemon" 2>/dev/null || { fail "the daemon exited at startup"; cat "$WORK/a.log"; exit 1; }
for p in $PROTOCOLS; do
  if learned "$p" >/dev/null 2>&1; then fail "$p has a route over a link that is down"; fi
done
ip link set late0 up
# The kernel removed it with the link.
ip addr add fe80::1/64 dev late0
await_all "link down at the start"
kill -0 "$daemon" 2>/dev/null || fail "the daemon exited"
if ((bad)); then
  for p in $PROTOCOLS; do case $p in ospf | isis) a show "$p"; a show "$p" database ;; ospf3 | rip | ripng) a show "$p" ;; bgp) a show bgp neighbors; a show bgp paths ;; esac; done
  a show routes
  echo "--- A"; tail -n 60 "$WORK/a.log"; echo "--- B"; tail -n 20 "$WORK/b.log"
fi
exit "$bad"
INNER

export WREN
run() { # run DIRECTORY PROTOCOL
  export WORK=$1 PROTOCOLS=$2
  mkdir "$WORK"
  config 1 late0 fe80::2 65002 >"$WORK/a.toml"
  config 2 late1 fe80::1 65001 >"$WORK/b.toml"
  smoke_ns --timeout 180 bash "$INNER"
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
((status == 0)) || { echo "late interface smoke test: FAIL"; exit 1; }
echo "late interface smoke test: OK"

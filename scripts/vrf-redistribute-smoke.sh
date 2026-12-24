#!/usr/bin/env bash
# Redistribution stays in one routing table: a protocol instance announces the routes
# of its own table (the main table, or the table of its `vrf`) and no others.
# Self-contained, rootless.
#
# One case per protocol and table, each in throwaway namespaces (`smoke_ns`):
# A <--veth--> B, with the protocol on the link. A has a static route that exists only
# in the main table, one that exists only in VRF "blue" (table 100), and one prefix
# that exists in both. In every case B must
#   1. learn the route of the table the instance on A runs in, and the shared prefix,
#   2. not learn the route of the other table,
#   3. keep the shared prefix when a reload on A removes it from the other table,
#   4. lose it when a reload removes it from the table of the instance,
#   5. see the same after a reload that starts the instance on A again (not BGP, which
#      a reload does not start again).
#
# The cases run side by side, so the whole script takes about one and a half minutes. Configs and
# logs stay in target/smoke/vrf-redistribute until the next run overwrites them.
#
# Usage:  bash scripts/vrf-redistribute-smoke.sh [case ...]     e.g. ospf-main rip-blue
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=scripts/lib/smoke.sh
source "$REPO/scripts/lib/smoke.sh"
WREN="${WREN:-$REPO/target/debug/wren}"
[[ -x "$WREN" ]] || (cd "$REPO" && cargo build -p wren-daemon)

WORK="$REPO/target/smoke/vrf-redistribute"
mkdir -p "$WORK"

# OSPFv3 and RIPng have no `vrf` setting, so they always run in the main table.
CASES=(ospf-main ospf-blue ospf3-main rip-main rip-blue ripng-main
  isis-main isis-blue babel-main babel-blue bgp-main bgp-blue)
[[ $# -gt 0 ]] && CASES=("$@")

static() { # <prefix> <vrf or empty>
  printf '[[static]]\nprefix = "%s"\nblackhole = true\n' "$1"
  [[ -z "$2" ]] || printf 'vrf = "%s"\n' "$2"
}

# The static routes of A, with the shared prefix in both tables, only in the table of
# the instance (own), or only in the other one (other).
statics() { # <both|own|other>
  local in_main=1 in_blue=1
  case "$1-$TABLE" in
    own-main | other-blue) in_blue=0 ;;
    own-blue | other-main) in_main=0 ;;
  esac
  static "$ONLY_MAIN" ""
  static "$ONLY_BLUE" blue
  [[ $in_main -eq 0 ]] || static "$SHARED" ""
  [[ $in_blue -eq 0 ]] || static "$SHARED" blue
}

instance() { # <own AS or system number> <peer number> <redistribution setting>
  printf '[%s]\nenabled = true\n%s\n' "$PROTO" "$3"
  [[ $TABLE == main ]] || printf 'vrf = "blue"\n'
  [[ $PROTO == bgp ]] || printf 'interfaces = ["ab"]\n'
  case "$PROTO" in
    ospf | ospf3) printf 'network-type = "point-to-point"\n' ;;
    isis)
      printf 'network-type = "point-to-point"\nlevel = "l2"\narea = "49.0001"\n'
      printf 'system-id = "0000.0000.000%s"\n' "$1"
      ;;
    bgp)
      printf 'local-as = 6500%s\nebgp-require-policy = false\n' "$1"
      printf '[[bgp.neighbor]]\naddress = "10.9.0.%s"\nremote-as = 6500%s\n' "$2" "$2"
      ;;
  esac
}

run_case() { # <protocol>-<table>
  PROTO="${1%-*}" TABLE="${1#*-}" DIR="$WORK/$1"
  local vrf='[[vrf]]\nname = "blue"\ntable = 100\n' source='redistribute = ["static"]' set
  [[ $PROTO != ospf3 ]] || source='redistribute-static = true'
  mkdir -p "$DIR"
  case "$PROTO" in
    ospf | rip | bgp) ONLY_MAIN=10.98.0.0/24 ONLY_BLUE=10.99.0.0/24 SHARED=10.97.0.0/24 ;;
    *) ONLY_MAIN=2001:db8:98::/64 ONLY_BLUE=2001:db8:99::/64 SHARED=2001:db8:97::/64 ;;
  esac
  for set in both own other; do
    { printf "router-id = \"10.0.0.1\"\n$vrf"; statics "$set"; instance 1 2 "$source"; } >"$DIR/a-$set.toml"
  done
  { printf "router-id = \"10.0.0.2\"\n$vrf"; instance 2 1 ""; } >"$DIR/b.toml"
  cp "$DIR/a-both.toml" "$DIR/a.toml"
  [[ $PROTO == bgp ]] || source+=$'\nredistribute-metric = 7'
  { printf "router-id = \"10.0.0.1\"\n$vrf"; statics both; instance 1 2 "$source"; } >"$DIR/a-again.toml"
  if [[ $TABLE == main ]]; then
    OWN=$ONLY_MAIN OTHER=$ONLY_BLUE RT=254
  else
    OWN=$ONLY_BLUE OTHER=$ONLY_MAIN RT=100
  fi
  export WREN PROTO TABLE OWN OTHER SHARED RT DIR
  smoke_ns --timeout 170 bash "$WORK/inner.sh"
}

cat >"$WORK/inner.sh" <<'EOF'
set -euo pipefail
unshare -n -- sleep 165 & B=$!
smoke_wait_netns "$B"
here() { "$@"; }
in_b() { nsenter -t "$B" -n "$@"; }
ip link add ab type veth peer name ab netns "$B"
for side in here in_b; do
  $side ip link set lo up
  $side ip link add blue type vrf table 100
  $side ip link set blue up
  [[ $TABLE == main ]] || $side ip link set ab master blue
done
ip addr add 10.9.0.1/24 dev ab; in_b ip addr add 10.9.0.2/24 dev ab
ip addr add 2001:db8:9::1/64 dev ab nodad; in_b ip addr add 2001:db8:9::2/64 dev ab nodad
ip link set ab up; in_b ip link set ab up
sleep 2 # IPv6 link-local addresses

"$WREN" --config "$DIR/a.toml" --backend kernel --socket "$DIR/a.sock" >"$DIR/a.log" 2>&1 & A=$!
in_b "$WREN" --config "$DIR/b.toml" --backend kernel --socket "$DIR/b.sock" >"$DIR/b.log" 2>&1 &

# What B learned over the link, in the table of its own instance.
learned() { in_b ip -4 route show table "$RT"; in_b ip -6 route show table "$RT"; }
has() { [[ $'\n'"$(learned)" == *$'\n'"$1 "* ]]; }
fail() { echo "FAIL: $*"; exit 1; }
# The other route must not come to B, and not come back to A from B either.
no_other() {
  ! has "$OTHER" || fail "B learned $OTHER, a route of another table"
  [[ -z "$(ip route show table "$RT" "$OTHER")" ]] || fail "A got $OTHER back from B"
}
reload() { cp "$DIR/a-$1.toml" "$DIR/a.toml"; kill -HUP "$A"; }

expect_own() { # <when>
  for _ in $(seq 120); do
    no_other
    if has "$OWN" && has "$SHARED"; then break; fi
    sleep 0.5
  done
  has "$OWN" || fail "$1: B did not learn $OWN, a route of the table of the instance"
  has "$SHARED" || fail "$1: B did not learn $SHARED, which is in both tables"
  sleep 3
  no_other
}
expect_own "start"

reload own
sleep 6
has "$SHARED" || fail "$SHARED was withdrawn although only the other table lost it"
has "$OWN" || fail "$OWN was withdrawn by a change in the other table"

reload other
for _ in $(seq 40); do has "$SHARED" || break; sleep 0.5; done
! has "$SHARED" || fail "$SHARED stayed although the table of the instance lost it"
has "$OWN" || fail "$OWN was withdrawn together with $SHARED"
no_other

reload again
expect_own "after the reload"
[[ $PROTO == bgp || "$(grep -c 'redistribution active' "$DIR/a.log")" == 2 ]] ||
  fail "the reload did not start the instance again"
echo "OK"
EOF

for case in "${CASES[@]}"; do
  (run_case "$case" >"$WORK/$case.out" 2>&1) &
done
wait

failed=0
for case in "${CASES[@]}"; do
  if [[ "$(tail -n 1 "$WORK/$case.out")" == OK ]]; then
    echo "OK: $case"
  else
    failed=1
    echo "FAIL: $case"
    sed 's/^/    /' "$WORK/$case.out"
    [[ ! -f "$WORK/$case/a.log" ]] || tail -n 6 "$WORK/$case/a.log" | sed 's/^/    A: /'
  fi
done
[[ $failed -eq 0 ]] && echo "redistribution per table smoke test: OK"
exit "$failed"

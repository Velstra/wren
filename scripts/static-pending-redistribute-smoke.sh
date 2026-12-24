#!/usr/bin/env bash
# Static routes that are not installed are not passed on. Self-contained, rootless: runs
# inside throwaway namespaces (`smoke_ns`) and never touches the host.
#
# A and B speak OSPFv2 and OSPFv3 over veth-ab, both with `redistribute-static`. A has
# static routes over wan0, which has no address at first, like an uplink before DHCP:
#   * 10.70.0.0/16 and 2001:db8:70::/48, which B must learn only while A has them;
#   * 10.77.0.0/16, for which B has a static route of its own that A can use meanwhile.
#
# Checks, at the start, once wan0 has its addresses, and after it went down:
#   * B has A's routes exactly while A can forward them;
#   * A uses B's route for 10.77.0.0/16 exactly while its own is missing.
#
# Usage:  bash scripts/static-pending-redistribute-smoke.sh
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=scripts/lib/smoke.sh
source "$REPO/scripts/lib/smoke.sh"
WREN="${WREN:-$REPO/target/debug/wren}"
[[ -x $WREN ]] || (cd "$REPO" && cargo build -p wren-daemon)

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

config() { # config ROUTER-ID — both protocols on the link between A and B
  printf 'router-id = "%s"\n' "$1"
  for p in ospf ospf3; do
    printf '[%s]\nenabled = true\nredistribute-static = true\ninterfaces = ["ab"]\n' "$p"
    printf 'network-type = "point-to-point"\n'
  done
}
static() { printf '[[static]]\nprefix = "%s"\nvia = "%s"\n' "$1" "$2"; }
{
  config 10.0.0.1
  static 10.70.0.0/16 192.0.2.1
  static 2001:db8:70::/48 2001:db8:1::1
  static 10.77.0.0/16 192.0.2.1
} >"$WORK/a.toml"
{ config 10.0.0.2; static 10.77.0.0/16 198.51.100.1; } >"$WORK/b.toml"

cat >"$WORK/inner.sh" <<'EOF'
set -euo pipefail
bad=0
in_b() { nsenter -t "$BPID" -n "$@"; }
# routes A|B — "PREFIX PROTOCOL" of what the kernel there has of the prefixes under test
routes() {
  local at=()
  [[ $1 == A ]] || at=(in_b)
  { "${at[@]}" ip -4 route; "${at[@]}" ip -6 route; } |
    awk '$1 ~ /^(10\.7[07]\.|2001:db8:70:)/ {for (i = 2; i < NF; i++) if ($i == "proto") print $1, $(i + 1)}' |
    sort | paste -sd,
}
expect() { # expect WHAT A-ROUTES B-ROUTES
  local a b
  for _ in $(seq 1 300); do
    a=$(routes A) b=$(routes B)
    [[ $a == "$2" && $b == "$3" ]] && break
    sleep 0.1
  done
  # And it stays like that.
  sleep 3
  a=$(routes A) b=$(routes B)
  if [[ $a == "$2" && $b == "$3" ]]; then echo "OK: $1"
  else echo "FAIL: $1"; echo "  A: $a"; echo "  B: $b"; bad=1; fi
}

ip link set lo up
setsid unshare -n -- sleep 180 & BPID=$!
sleep 0.3
no_dad='echo 0 >/proc/sys/net/ipv6/conf/default/accept_dad'
sh -c "$no_dad"; in_b sh -c "$no_dad"
ip link add ab type veth peer name ab netns "$BPID"
ip link add wan0 type veth peer name wan0p
ip link set wan0p up
in_b ip link set lo up
in_b ip link add wan0 type dummy
for i in ab wan0; do in_b ip link set "$i" up; done
ip addr add 10.0.12.1/24 dev ab; in_b ip addr add 10.0.12.2/24 dev ab
in_b ip addr add 198.51.100.2/24 dev wan0
ip link set ab up
# OSPFv3 leaves out a link that has no usable link-local address when it starts.
usable() { "$@" ip -6 -o addr show dev ab scope link -tentative | grep -q inet6; }
for _ in $(seq 1 100); do usable env && usable in_b && break; sleep 0.1; done

"$WREN" --config "$WORK/a.toml" --backend kernel --socket "$WORK/a.sock" >"$WORK/a.log" 2>&1 &
in_b "$WREN" --config "$WORK/b.toml" --backend kernel --socket "$WORK/b.sock" >"$WORK/b.log" 2>&1 &

expect "wan0 has no address" "10.77.0.0/16 ospf" "10.77.0.0/16 static"
ip link set wan0 up
ip addr add 192.0.2.2/24 dev wan0; ip addr add 2001:db8:1::2/64 dev wan0
expect "wan0 has its addresses" \
  "10.70.0.0/16 static,10.77.0.0/16 static,2001:db8:70::/48 static" \
  "10.70.0.0/16 ospf,10.77.0.0/16 static,2001:db8:70::/48 ospf"
ip link set wan0 down
expect "wan0 is down" "10.77.0.0/16 ospf" "10.77.0.0/16 static"
kill "$BPID" 2>/dev/null || true
exit "$bad"
EOF

export WREN WORK
rc=0
smoke_ns --timeout 170 bash "$WORK/inner.sh" || rc=$?
if [[ $rc -ne 0 ]]; then
  for r in a b; do echo "--- log of $r ---"; tail -n 60 "$WORK/$r.log" || true; done
  exit 1
fi
echo "pending static routes and redistribution smoke test: OK"

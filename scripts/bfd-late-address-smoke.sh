#!/usr/bin/env bash
# BFD smoke test for a boot that brings the addresses late: A starts without an address on
# its link, gets it a few seconds later, and its BFD session with B has to come Up without a
# restart. Rootless, in throwaway `unshare -Urn` namespaces.
#
#   plain    A has no route to B at all when it starts
#   default  A has a default route over another link, so BFD first takes the address of that one
#
# Topology: A (AS 65001) <-eBGP with BFD-> B (AS 65002). At the end the link is cut, and BGP
# has to notice by BFD and not by its hold time of 180 s.
#
# Usage:  bash scripts/bfd-late-address-smoke.sh
#   WREN  a wren binary to use instead of building one
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
if [[ -z "${WREN:-}" ]]; then
  (cd "$REPO" && cargo build -p wren-daemon)
  WREN="$REPO/target/debug/wren"
fi
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

config() {  # <own address> <own AS> <peer> <peer AS>
  cat <<EOF
router-id = "$1"
[bfd]
min-tx = 200
min-rx = 200
detect-mult = 3
[bgp]
enabled = true
local-as = $2
hold-time = 180
ebgp-require-policy = false
[[bgp.neighbor]]
address = "$3"
remote-as = $4
bfd = true
EOF
}
config 10.0.0.1 65001 10.0.0.2 65002 >"$WORK/a.toml"
config 10.0.0.2 65002 10.0.0.1 65001 >"$WORK/b.toml"

export WREN WORK
for mode in plain default; do
  MODE=$mode timeout 90 unshare -Urnm --pid --fork --kill-child bash -c '
    set -e
    mount -t proc proc /proc
    ip link set lo up
    unshare -n -- sleep 80 & B=$!
    until [[ "$(readlink /proc/$B/ns/net)" != "$(readlink /proc/self/ns/net)" ]]; do sleep 0.1; done
    ip link add veth0 type veth peer name veth1 netns $B
    ip link set veth0 up
    nsenter -t $B -n ip addr add 10.0.0.2/24 dev veth1
    nsenter -t $B -n ip link set veth1 up
    if [[ $MODE == default ]]; then
      ip link add mgmt0 type dummy
      ip addr add 192.0.2.10/24 dev mgmt0
      ip link set mgmt0 up
      ip route add default via 192.0.2.1
    fi
    nsenter -t $B -n "$WREN" --config "$WORK/b.toml" --backend kernel --socket "$WORK/$MODE-b.sock" >"$WORK/$MODE-b.log" 2>&1 &
    "$WREN" --config "$WORK/a.toml" --backend kernel --socket "$WORK/$MODE-a.sock" >"$WORK/$MODE-a.log" 2>&1 &
    show() { "$WREN" --socket "$WORK/$MODE-a.sock" show "$@" 2>/dev/null || true; }
    bfd_up() { show bfd | grep -qE "10\.0\.0\.2 +Up"; }
    bgp_up() { show bgp neighbors | grep -q "10.0.0.2 AS 65002 Established"; }
    both_up() { bfd_up && bgp_up; }
    bgp_down() { ! bgp_up; }
    within() {  # <tenths of a second> <command>
      local i; for i in $(seq "$1"); do "$2" && return 0; sleep 0.1; done; return 1
    }
    fail() { echo "FAIL ($MODE): $1"; show bfd; show bgp neighbors; cat "$WORK/$MODE-a.log"; exit 1; }

    sleep 3
    ip addr add 10.0.0.1/24 dev veth0
    within 300 both_up || fail "BFD and BGP did not come up after the address"
    nsenter -t $B -n ip link set veth1 down
    within 50 bgp_down || fail "BGP did not notice the cut link by BFD"
    echo "OK ($MODE): BFD came Up after the address, and BGP follows it"
  '
done
echo "BFD late address smoke test: OK"

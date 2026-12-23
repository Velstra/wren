#!/usr/bin/env bash
# BFD in a VRF smoke test. Self-contained, rootless.
#
# Topology: A has two neighbours with the same address, 10.0.0.2: B on a link in the VRF
# `blue` (a BGP neighbour, `vrf = "blue"`) and C in the default VRF (OSPFv2). B is a
# neighbour over link-local addresses as well. `udp_l3mdev_accept` is off, as by default.
#
#   1. the daemon starts before the VRF exists: BFD comes Up once it does;
#   2. all three sessions are Up at once;
#   3. B stops sending: its two sessions fall, C's stays Up;
#   4. the VRF is deleted and created again: B's sessions come back on their own.
#
# Usage:  bash scripts/bfd-vrf-smoke.sh
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=scripts/lib/smoke.sh
source "$REPO/scripts/lib/smoke.sh"
WREN="${WREN:-$REPO/target/debug/wren}"

if [[ "$WREN" == "$REPO/target/debug/wren" ]]; then
  echo "building wren (debug) ..."
  (cd "$REPO" && cargo build -p wren-daemon)
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

bgp() { # AS PEER-AS PEER4 PEER6 [LINE]
  cat <<EOF
[bgp]
enabled             = true
local-as            = $1
ebgp-require-policy = false
${5:-}
[[bgp.neighbor]]
address   = "$3"
remote-as = $2
bfd       = true
[[bgp.neighbor]]
address   = "$4"
remote-as = $2
bfd       = true
EOF
}
ospf() { # INTERFACE
  cat <<EOF
[ospf]
enabled      = true
interfaces   = ["$1"]
network-type = "point-to-point"
bfd          = true
EOF
}
{
  echo 'router-id = "10.0.0.1"'
  bgp 65001 65002 10.0.0.2 fe80::2%veth0 'vrf = "blue"'
  ospf veth2
  printf '[[vrf]]\nname  = "blue"\ntable = 100\n'
} >"$WORK/a.toml"
{ echo 'router-id = "10.0.0.2"'; bgp 65002 65001 10.0.0.1 fe80::1%veth1; } >"$WORK/b.toml"
{ echo 'router-id = "10.0.0.3"'; ospf veth3; } >"$WORK/c.toml"

export WREN WORK
smoke_ns --timeout 170 bash -c '
  set -e
  ip link set lo up
  setsid unshare -n -- sleep 160 & B=$!
  setsid unshare -n -- sleep 160 & C=$!
  sleep 0.3
  ip link add veth0 type veth peer name veth1; ip link set veth1 netns $B
  # No other link-local address than the ones below, or the kernel may send from it.
  sysctl -wq net.ipv6.conf.veth0.addr_gen_mode=1
  nsenter -t $B -n sysctl -wq net.ipv6.conf.veth1.addr_gen_mode=1
  ip link add veth2 type veth peer name veth3; ip link set veth3 netns $C
  ip addr add 10.0.0.1/24 dev veth2; ip link set veth2 up
  blue() {
    ip link add blue type vrf table 100; ip link set blue up
    ip link set veth0 master blue; ip link set veth0 up
    ip addr replace 10.0.0.1/24 dev veth0; ip addr replace fe80::1/64 dev veth0 nodad
  }
  nsenter -t $B -n sh -c "ip link set lo up; ip addr add 10.0.0.2/24 dev veth1
    ip addr add fe80::2/64 dev veth1 nodad; ip link set veth1 up"
  nsenter -t $C -n sh -c "ip link set lo up; ip addr add 10.0.0.2/24 dev veth3; ip link set veth3 up"

  for n in b c; do
    p=$B; [[ $n == c ]] && p=$C
    nsenter -t $p -n "$WREN" --config "$WORK/$n.toml" --backend kernel --socket "$WORK/$n.sock" >"$WORK/$n.log" 2>&1 &
  done
  ip link set veth0 up
  "$WREN" --config "$WORK/a.toml" --backend kernel --socket "$WORK/a.sock" >"$WORK/a.log" 2>&1 &

  bfd_a() { "$WREN" --socket "$WORK/a.sock" show bfd 2>/dev/null || true; }
  blue_up() { bfd_a | grep -cE "^10\.0\.0\.2 +Up .* 100 +single " || true; }
  main_up() { bfd_a | grep -cE "^10\.0\.0\.2 +Up .* main +single " || true; }
  ll_up() { bfd_a | grep -cE "^fe80::2 +Up " || true; }
  state() { echo "$(blue_up)$(main_up)$(ll_up)"; }
  # expect NAME BLUE-MAIN-LINKLOCAL TENTHS
  expect() {
    for _ in $(seq "$3"); do [[ $(state) == "$2" ]] && break; sleep 0.1; done
    echo "$1=$(state)" >>"$WORK/result.txt"
    echo "=== $1 ==="; bfd_a
  }

  sleep 3
  bfd_a | grep -cE "^10\.0\.0\.2 +Down .* 100 +single " >"$WORK/early.txt" || true
  grep -c "BFD cannot send to the peer yet.*no VRF device" "$WORK/a.log" >"$WORK/reasons.txt" || true
  blue
  expect up 111 400
  sleep 3
  expect stays 111 1
  # Nobody else may share the port, or it would take the packets.
  if python3 -c "import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
s.bind((\"0.0.0.0\", 3784))" 2>/dev/null; then echo shared=1; else echo shared=0; fi >>"$WORK/result.txt"
  nsenter -t $B -n ip link set veth1 down
  expect cut 010 50
  nsenter -t $B -n ip link set veth1 up
  nsenter -t $B -n ip addr replace fe80::2/64 dev veth1 nodad
  expect back 111 200
  # Down first: in the default VRF its subnet would be the one of the link to C.
  ip link set veth0 down; ip link del blue
  expect deleted 010 50
  blue
  expect again 111 200
  kill $B $C 2>/dev/null || true
'

echo "=== checks ==="
ok=1
check() { if eval "$2"; then echo "OK: $1"; else echo "FAIL: $1"; ok=0; fi; }
has() { grep -qx "$1" "$WORK/result.txt"; }
check "without the VRF the session is listed as Down"    "[[ \$(cat '$WORK/early.txt') == 1 ]]"
check "the reason is logged once"                         "[[ \$(cat '$WORK/reasons.txt') == 1 ]]"
check "one address Up in two VRFs, and a link-local one"  "has up=111 && has stays=111"
check "the port is not left open to other processes"        "has shared=0"
check "a cut link in the VRF spares the default VRF"      "has cut=010"
check "both come back"                                    "has back=111"
check "deleting the VRF takes only its sessions down"     "has deleted=010"
check "they come back with a new VRF device"              "has again=111"

[[ $ok -eq 1 ]] || { echo "--- A ---"; tail -40 "$WORK/a.log"; cat "$WORK/result.txt"; }
[[ $ok -eq 1 ]] && echo "BFD VRF smoke test: OK"
exit $(( ok == 1 ? 0 : 1 ))

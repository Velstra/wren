#!/usr/bin/env bash
# Interop case: TCP-AO (RFC 5925) with HMAC-SHA-1. Only BIRD has it.
#
#   Wren  AS 65001  wren0 10.0.0.1/24 10.0.1.1/24   announces 10.11.1.0/24
#   peer  AS 65002  peer0 10.0.0.2/24 10.0.1.2/24   announces 10.22.1.0/24
#
# Two sessions. The first has the same key at both ends and has to exchange routes. The
# keys of the second differ in their last four characters only: it has to stay down for
# the whole window. The kernel does the checking, so this shows that Wren gives it the
# whole key, as another implementation does.
#
# Usage: bash scripts/interop/tcp-ao.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main tcp-ao "$@"
[[ "$PEER" == bird ]] || interop_na "FRR has no TCP-AO"
interop_require_peer

cat >"$CASE_DIR/wren.toml" <<EOF
router-id = "10.0.0.1"
[bgp]
enabled             = true
local-as            = 65001
hold-time           = 30
network             = ["10.11.1.0/24"]
ebgp-require-policy = false
[[bgp.neighbor]]
address   = "10.0.0.2"
remote-as = 65002
ao-key    = "a shared secret"
ao-key-id = 1
[[bgp.neighbor]]
address   = "10.0.1.2"
remote-as = 65002
ao-key    = "a shared secret"
ao-key-id = 1
EOF

interop_topology
ip addr add 10.0.0.1/24 dev "$WREN_IF"
ip addr add 10.0.1.1/24 dev "$WREN_IF"
in_peer ip addr add 10.0.0.2/24 dev "$PEER_IF"
in_peer ip addr add 10.0.1.2/24 dev "$PEER_IF"

bird_session() {  # <name> <subnet> <key>
  cat <<EOF
protocol bgp $1 {
  local 10.0.$2.2 as 65002;
  neighbor 10.0.$2.1 as 65001;
  hold time 30;
  connect retry time 5;
  error wait time 5, 10;
  authentication ao;
  keys { key { id 1; secret "$3"; algorithm hmac sha1; preferred; }; };
  ipv4 { import all; export where source = RTS_STATIC; };
}
EOF
}
{
  cat <<EOF
log "$CASE_DIR/bird.log" all;
router id 10.0.0.2;
protocol device {}
protocol static { ipv4; route 10.22.1.0/24 unreachable; }
EOF
  bird_session same 0 "a shared secret"
  bird_session other 1 "a shared seCRET"
} >"$CASE_DIR/bird.conf"
bird_start

pcap_start
wren_start

check_within 30 same-up "the same key: session Established" \
  out_has '10\.0\.0\.2 AS 65002 Established' wren_cli show bgp neighbors
check_within 15 same-in "the same key: 10.22.1.0/24 in Wren's FIB" \
  out_has '10\.22\.1\.0/24 via 10\.0\.0\.2' ip -4 route show 10.22.1.0/24
check_within 15 same-out "the same key: BIRD has 10.11.1.0/24" \
  out_has '10\.11\.1\.0/24' birdc show route protocol same
check_never 20 other-down "a key that ends otherwise: no session" \
  out_has '10\.0\.1\.2 AS 65002 Established' wren_cli show bgp neighbors

snapshot converged
interop_finish

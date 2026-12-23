#!/usr/bin/env bash
# Interop case: Wren is an ASBR in an OSPFv2 NSSA and loses the first address of its
# interface while it runs; a second one in the same network stays. The adjacency holds.
# The border router translates Wren's type-7 LSA only with a forwarding address that it
# can reach (RFC 3101 section 3.2), so the LSA has to name the second address.
#
# Usage: bash scripts/interop/ospf-nssa-address.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main ospf-nssa-address "$@"
interop_require_peer
# shellcheck source=scripts/interop/igp.sh
source "$INTEROP_LIB_DIR/igp.sh"
# shellcheck source=scripts/interop/ospf-lib.sh
source "$INTEROP_LIB_DIR/ospf-lib.sh"

IGP=ospf FAMS=4
OSPF_AREA=0.0.0.1 OSPF_AREA_KIND=nssa PEER_STUB_AREA=0.0.0.0
ospf_start
sysctl -qw "net.ipv4.conf.$WREN_IF.promote_secondaries=1"
ip addr add 10.0.0.77/24 dev "$WREN_IF"
# The stub network would otherwise provide the address.
ip addr del "${WREN_ADDR[4]}/24" dev dum0
require_within 40 adj "adjacency complete on both sides" adjacent
check_within 20 type5 "peer: Wren's external is translated to type 5" ospf_peer_type5 "${WREN_EXT[4]%/*}"

ip addr del 10.0.0.1/24 dev "$WREN_IF"
sleep 10 # the peer has the new type-7 LSA and has withdrawn what it no longer translates
check after-adj "the adjacency holds" adjacent
check after-type5 "peer: the external is still translated to type 5" ospf_peer_type5 "${WREN_EXT[4]%/*}"
check_within 5 after-fib "peer: Wren's external ${WREN_EXT[4]} in RIB and FIB" in_peer_all 4 "${WREN_EXT[4]}"
check_within 5 after-fwd "the peer reaches ${WREN_EXT_ADDR[4]}" peer_ping "${PEER_ADDR[4]}" "${WREN_EXT_ADDR[4]}"
igp_snapshot after
interop_finish

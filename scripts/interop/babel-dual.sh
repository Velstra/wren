#!/usr/bin/env bash
# Interop case: Babel (RFC 8966) carrying IPv4 and IPv6 over one link. The packets
# travel over IPv6, so an IPv4 route needs an IPv4 next hop of its own, in a Next
# Hop TLV (section 4.6.8), which must not be taken for the next hop of the IPv6
# routes in the same packet.
#
# Usage: bash scripts/interop/babel-dual.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main babel-dual "$@"
interop_require_peer
# shellcheck source=scripts/interop/igp.sh
source "$INTEROP_LIB_DIR/igp.sh"
# shellcheck source=scripts/interop/babel-lib.sh
source "$INTEROP_LIB_DIR/babel-lib.sh"

IGP=babel FAMS="4 6"
babel_start

# How the known defect looks on the wire: updates for IPv4, and no Next Hop TLV.
no_ipv4_at_peer() { ! in_peer_rib 4 "${WREN_NET[4]}" && ! in_peer_rib 4 "${WREN_EXT[4]}"; }
known="peer4 peer4-ext fwd4"
what="Wren sends IPv4 updates without a Next Hop TLV, so the peer drops them"
if [[ "$PEER" == bird ]]; then
  known+=" fib6 fib6-ext peer6 peer6-ext fwd6"
  what+="; Wren uses the IPv4 next hop of a packet for its IPv6 routes too, which the kernel refuses. BIRD discards the whole packet, IPv6 routes included"
fi
interop_known_fail "$known" "$what" no_ipv4_at_peer

require_within 30 adj "adjacency complete on both sides" adjacent
for f in 4 6; do
  check_within 20 "rib$f" "Wren: ${PEER_NET[$f]} in the RIB" in_wren_rib "${PEER_NET[$f]}"
  check_within 5 "fib$f" "Wren: ${PEER_NET[$f]} in the FIB" in_wren_fib "$f" "${PEER_NET[$f]}"
  check_within 5 "fib$f-ext" "Wren: ${PEER_EXT[$f]} in the FIB" in_wren_fib "$f" "${PEER_EXT[$f]}"
  check_within 20 "peer$f" "peer: ${WREN_NET[$f]} in RIB and FIB" in_peer_all "$f" "${WREN_NET[$f]}"
  check_within 5 "peer$f-ext" "peer: ${WREN_EXT[$f]} in RIB and FIB" in_peer_all "$f" "${WREN_EXT[$f]}"
  check_within 5 "fwd$f" "forwarding between the stub networks, both directions" both_ways "$f"
done
igp_snapshot up
interop_finish

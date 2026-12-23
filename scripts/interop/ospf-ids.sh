#!/usr/bin/env bash
# Interop case: external OSPFv2 networks with the same address and up to four different
# masks. They come and go one by one, and the routes of the others stay. Then Wren
# restarts with other networks while the peer still has the old LSAs.
#
# Usage: bash scripts/interop/ospf-ids.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main ospf-ids "$@"
interop_require_peer
# shellcheck source=scripts/interop/igp.sh
source "$INTEROP_LIB_DIR/igp.sh"
# shellcheck source=scripts/interop/ospf-lib.sh
source "$INTEROP_LIB_DIR/ospf-lib.sh"
# shellcheck source=scripts/interop/ospf-ids-lib.sh
source "$INTEROP_LIB_DIR/ospf-ids-lib.sh"

WREN_STATICS=(44.0.0.0/16) PEER_STATICS=(45.0.0.0/16)
igp_topology
ids_wren_conf
ids_peer_conf
igp_peer_start
pcap_start
wren_start
require_within 40 adj "adjacency complete on both sides" adjacent
check_within 20 first-peer "peer: 44.0.0.0/16 in RIB and FIB" ids_at_peer 44.0.0.0/16
check_within 20 first-wren "Wren: 45.0.0.0/16 in RIB and FIB" ids_at_wren 45.0.0.0/16

ip monitor route >"$CASE_DIR/monitor-wren.txt" &
MONITORS=$!
in_peer ip monitor route >"$CASE_DIR/monitor-peer.txt" &
MONITORS+=" $!"
sleep 0.5
ids_wren_set 44.0.0.0/16 44.0.0.0/8
ids_peer_add 45.0.0.0/8
check_within 10 wide-peer "peer: the /8 as well" ids_at_peer 44.0.0.0/8 44.0.0.0/16
check_within 10 wide-wren "Wren: the /8 as well" ids_at_wren 45.0.0.0/8 45.0.0.0/16
ids_wren_set 44.0.0.0/16 44.0.0.0/8 44.0.0.0/24 44.0.0.0/32
ids_peer_add 45.0.0.0/24
check_within 10 all-peer "peer: /8, /16, /24 and /32" ids_at_peer 44.0.0.0/8 44.0.0.0/16 44.0.0.0/24 44.0.0.0/32
check_within 10 all-wren "Wren: /8, /16 and /24" ids_at_wren 45.0.0.0/8 45.0.0.0/16 45.0.0.0/24
igp_snapshot all
ids_wren_set 44.0.0.0/16 44.0.0.0/24 44.0.0.0/32
check_within 10 gone "the /8 is withdrawn: it left the peer's RIB and FIB" gone_from_peer 4 44.0.0.0/8
check rest "the /8 is withdrawn: the peer has the others" ids_at_peer 44.0.0.0/16 44.0.0.0/24 44.0.0.0/32
sleep 1
# shellcheck disable=SC2086
kill $MONITORS
check stay-peer "no route that stays was deleted at the peer" \
  not grep -E '^Deleted.* 44\.0\.0\.0(/16|/24)? ' "$CASE_DIR/monitor-peer.txt"
check stay-wren "none was deleted at Wren" not grep -E '^Deleted.* 45\.0\.0\.0/16 ' "$CASE_DIR/monitor-wren.txt"

ids_wren_restart 44.0.0.0/24 44.0.0.0/8
check_within 40 restart "restarted with /24 and /8: the peer has both" ids_at_peer 44.0.0.0/8 44.0.0.0/24
check_within 15 restart-gone "restarted with /24 and /8: /16 and /32 left the peer" \
  eval 'gone_from_peer 4 44.0.0.0/16 && gone_from_peer 4 44.0.0.0/32'
igp_snapshot restart
# The LSAs of 44.0.0.0/8 and 44.0.0.0/16 have the same checksum.
ids_wren_set 44.0.0.0/8
check_within 10 one "only the /8 is left" eval 'ids_at_peer 44.0.0.0/8 && gone_from_peer 4 44.0.0.0/24'
ids_wren_restart 44.0.0.0/16
check_within 40 alike "restarted with /16 instead of /8: the peer has the /16" ids_at_peer 44.0.0.0/16
check_within 15 alike-gone "restarted with /16 instead of /8: the /8 left the peer" gone_from_peer 4 44.0.0.0/8
igp_snapshot alike
interop_finish

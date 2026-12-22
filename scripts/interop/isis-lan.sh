#!/usr/bin/env bash
# Interop case: IS-IS at level 2 with three routers on one LAN. The designated router
# (DIS) crashes, Wren takes over and gives the role back when it returns; then the
# third router is cut off at the switch and returns. Topology: lan-lib.sh.
#
# Usage: bash scripts/interop/isis-lan.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main isis-lan "$@"
[[ "$PEER" == frr ]] || interop_na "BIRD does not implement IS-IS"
interop_require_peer
# shellcheck source=scripts/interop/igp.sh
source "$INTEROP_LIB_DIR/igp.sh"
# shellcheck source=scripts/interop/isis-lib.sh
source "$INTEROP_LIB_DIR/isis-lib.sh"
# shellcheck source=scripts/interop/lan-lib.sh
source "$INTEROP_LIB_DIR/lan-lib.sh"

IGP=isis FAMS=4 IGP_EXT=0
ISIS_TYPE=broadcast WREN_PRIO=90 PEER_PRIO=100 THIRD_PRIO=50
# Who is DIS, as Wren sees it. The DIS names the LAN: its LSP of the LAN lists us all.
isis_dis() { out_has "^$WREN_IF .* dis-l2 $(isis_sysid "$1")\\." wren_cli show isis interfaces; }
lan_start
interop_known_fail up "$ISIS_NEXTHOP" isis_no_nexthop
require_within 40 up "three routers: Wren has the routes of both and forwards" lan_complete
check_within 5 up-dis "the peer is DIS" isis_dis "$PEER_RID"
igp_snapshot up
igp_peer_kill
check_within 25 dis-dead "the DIS crashed: its network left Wren's RIB and FIB" lan_without peer
check_within 10 dis-dead-new "the DIS crashed: Wren is DIS" isis_dis "$WREN_RID"
check_within 20 dis-dead-third "the DIS crashed: Wren and the third router have their routes" lan_with third
igp_snapshot dis-dead
igp_peer_again
require_within 40 dis-back "the old DIS is back: all routes are there" lan_complete
check_within 10 dis-back-same "the old DIS is back: it takes the role again" isis_dis "$PEER_RID"
lan_cut third
check_within 25 cut "the third router is cut off: its network left Wren's RIB and FIB" lan_without third
check_within 10 cut-peer "the third router is cut off: Wren and the peer have their routes" lan_with peer
lan_heal third
require_within 40 heal "the LAN is whole again: all routes are there" lan_complete
igp_snapshot heal
interop_finish

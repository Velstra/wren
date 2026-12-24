#!/usr/bin/env bash
# Interop case: OSPFv3 on a broadcast link (RFC 5340) with Wren as the designated
# router. Topology and phases: igp.sh. ospf3-broadcast-peer is the other way round, and
# the two are the rounds of ospf-broadcast. They are cases of their own because Wren has
# no timer options for OSPFv3: the wait timer before each election is the RFC default of
# 40 s, and it runs at the start and after each of the two link flaps.
#
# Usage: bash scripts/interop/ospf3-broadcast.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main ospf3-broadcast "$@"
interop_require_peer
# shellcheck source=scripts/interop/igp.sh
source "$INTEROP_LIB_DIR/igp.sh"
# shellcheck source=scripts/interop/ospf-lib.sh
source "$INTEROP_LIB_DIR/ospf-lib.sh"

IGP=ospf3 FAMS=6
OSPF_TYPE=broadcast WREN_PRIO=100 PEER_PRIO=50
ospf_start
ospf_dr_round wren-dr 70
interop_finish

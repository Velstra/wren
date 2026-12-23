#!/usr/bin/env bash
# Interop case: several areas in OSPFv3 with the peer as the border router and Wren behind it. External
# networks of a router in one area have to reach the routers in the other. Topology:
# ospf-areas-lib.sh.
#
# Usage: bash scripts/interop/ospf3-areas-inside.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main ospf3-areas-inside "$@"
interop_require_peer
# shellcheck source=scripts/interop/igp.sh
source "$INTEROP_LIB_DIR/igp.sh"
# shellcheck source=scripts/interop/ospf-lib.sh
source "$INTEROP_LIB_DIR/ospf-lib.sh"
# shellcheck source=scripts/interop/lan-lib.sh
source "$INTEROP_LIB_DIR/lan-lib.sh"
# shellcheck source=scripts/interop/ospf-areas-lib.sh
source "$INTEROP_LIB_DIR/ospf-areas-lib.sh"

IGP=ospf3 FAMS=6 AREAS_ROLE=inside
areas_case
interop_finish

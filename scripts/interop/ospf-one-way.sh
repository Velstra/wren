#!/usr/bin/env bash
# Interop case: OSPFv2 on a link that fails in one direction. The peer does not hear Wren
# any more and says so in its Hellos, which still arrive. Wren has to give up the routes.
#
# Usage: bash scripts/interop/ospf-one-way.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main ospf-one-way "$@"
interop_require_peer
# shellcheck source=scripts/interop/igp.sh
source "$INTEROP_LIB_DIR/igp.sh"
# shellcheck source=scripts/interop/ospf-lib.sh
source "$INTEROP_LIB_DIR/ospf-lib.sh"

IGP=ospf FAMS=4
ospf_one_way_case 20
interop_finish

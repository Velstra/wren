#!/usr/bin/env bash
# Interop case: RIPng when the link in use fails and there is a second path over
# another router. The traffic has to move within a second when the interface goes
# down or loses the carrier. Topology and method: link-down-lib.sh.
#
# Usage: bash scripts/interop/link-down-ripng.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main link-down-ripng "$@"
interop_require_peer
# shellcheck source=scripts/interop/igp.sh
source "$INTEROP_LIB_DIR/igp.sh"
# shellcheck source=scripts/interop/rip-lib.sh
source "$INTEROP_LIB_DIR/rip-lib.sh"
# shellcheck source=scripts/interop/lan-lib.sh
source "$INTEROP_LIB_DIR/lan-lib.sh"
# shellcheck source=scripts/interop/parallel-lib.sh
source "$INTEROP_LIB_DIR/parallel-lib.sh"
# shellcheck source=scripts/interop/link-down-lib.sh
source "$INTEROP_LIB_DIR/link-down-lib.sh"

IGP=ripng FAMS=6 IGP_EXT=0
interop_known_fail "down-outage6 carrier-outage6" "$LINK_DOWN_STAYS" link_down_stays
link_down_case 60
interop_finish

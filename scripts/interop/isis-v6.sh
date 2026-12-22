#!/usr/bin/env bash
# Interop case: IS-IS (ISO/IEC 10589, RFC 1195, RFC 5308) at level 2 on a
# point-to-point link, for IPv6 only, because `isis` ends at the first family that
# fails. FRR only: BIRD has no IS-IS.
# Topology and phases: igp.sh.
#
# Usage: bash scripts/interop/isis-v6.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main isis-v6 "$@"
[[ "$PEER" == frr ]] || interop_na "BIRD does not implement IS-IS"
interop_require_peer
# shellcheck source=scripts/interop/igp.sh
source "$INTEROP_LIB_DIR/igp.sh"
# shellcheck source=scripts/interop/isis-lib.sh
source "$INTEROP_LIB_DIR/isis-lib.sh"

IGP=isis FAMS=6

isis_start
interop_known_fail up-rib6 "Wren takes the next hop from the interface addresses in the neighbour's LSP, where FRR puts no IPv6 address, and not from its Hellos: there is no route" \
  out_has "0000.0000.0002" wren_cli show isis database
igp_lifecycle 40
interop_finish

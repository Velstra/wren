#!/usr/bin/env bash
# Interop case: the OSPFv3 authentication trailer (RFC 7166) with HMAC-SHA-256. With
# the same key the adjacency forms and routes are exchanged; with different keys
# there is no adjacency and no route for a full window.
#
# Usage: bash scripts/interop/ospf3-auth.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main ospf3-auth "$@"
interop_require_peer
# shellcheck source=scripts/interop/igp.sh
source "$INTEROP_LIB_DIR/igp.sh"
# shellcheck source=scripts/interop/ospf-lib.sh
source "$INTEROP_LIB_DIR/ospf-lib.sh"

IGP=ospf3 FAMS=6
ospf3_auth_rejected() {
  if [[ "$PEER" == frr ]]; then not peer_adj; else grep -q 'Authentication failed for nbr .* wrong authentication code' "$CASE_DIR/bird.log"; fi
}
OSPF_AUTH=hmac-sha256
ospf_start
interop_known_fail sha256-adj "Wren leaves the Cryptographic Protocol ID (0x0001) out of the HMAC key (RFC 7166 section 4.5): each side drops the other's packets" \
  ospf3_auth_rejected
igp_converged sha256 60
ospf_auth_round sha256-wrong hmac-sha256 wrongkey
interop_finish

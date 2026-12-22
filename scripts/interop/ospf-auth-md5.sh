#!/usr/bin/env bash
# Interop case: OSPFv2 with keyed MD5 (RFC 2328 appendix D.3). With the same key the
# adjacency forms and routes are exchanged; with different keys there is no adjacency
# and no route for a full window.
#
# Usage: bash scripts/interop/ospf-auth-md5.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main ospf-auth-md5 "$@"
interop_require_peer
# shellcheck source=scripts/interop/igp.sh
source "$INTEROP_LIB_DIR/igp.sh"
# shellcheck source=scripts/interop/ospf-lib.sh
source "$INTEROP_LIB_DIR/ospf-lib.sh"

IGP=ospf FAMS=4
OSPF_AUTH=md5
md5_replay_drops() {
  [[ "$PEER" == frr ]] && grep -q 'ospf_auth_check_md5_digest bad sequence' "$CASE_DIR/frr/ospfd.log"
}
ospf_start
if [[ "$PEER" == frr ]]; then
  interop_known_fail "md5-replay md5-adj" "Wren uses the time in seconds as the cryptographic sequence number; FRR wants every packet to have a higher one and drops all but the first of a second" \
    md5_replay_drops
fi
# The adjacency forms now and then in spite of the drops, so look for them as well.
wait_until 30 "adjacency" adjacent || true
check md5-replay "the peer takes none of Wren's packets for a replay" not md5_replay_drops
igp_converged md5 30
ospf_auth_round md5-wrong md5 wrongkey
interop_finish

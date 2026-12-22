#!/usr/bin/env bash
# Interop case: IS-IS authentication, with a password (ISO/IEC 10589) and with
# HMAC-MD5 (RFC 5304), on Hellos, LSPs and sequence number PDUs. A wrong key and no
# key keep the adjacency and the routes away. FRR has no RFC 5310 (HMAC-SHA).
#
# Usage: bash scripts/interop/isis-auth.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main isis-auth "$@"
[[ "$PEER" == frr ]] || interop_na "BIRD does not implement IS-IS"
interop_require_peer
# shellcheck source=scripts/interop/igp.sh
source "$INTEROP_LIB_DIR/igp.sh"
# shellcheck source=scripts/interop/isis-lib.sh
source "$INTEROP_LIB_DIR/isis-lib.sh"

IGP=isis FAMS=4 IGP_EXT=0
isis_auth_refused() {  # <phase> <what>
  isis_again
  check_never 12 "$1" "$2: no adjacency" adjacent_somewhere
  check "$1-rib" "$2: no route of the peer" gone_from_wren 4 "${PEER_NET[4]}"
}
adjacent_somewhere() { wren_adj || peer_adj; }
WREN_AUTH=hmac-md5 PEER_AUTH=hmac-md5
isis_start
interop_known_fail md5-fib4 "$ISIS_NEXTHOP" isis_no_nexthop
igp_converged md5 40
WREN_KEY=wrongkey
isis_auth_refused md5-wrong "wrong HMAC-MD5 key"
WREN_AUTH=none
isis_auth_refused md5-none "no authentication at Wren"
WREN_AUTH=text PEER_AUTH=text WREN_KEY=interop1
isis_again
igp_converged text 40
interop_finish

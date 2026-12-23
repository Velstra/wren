# shellcheck shell=bash
# For the cases ospf-ids and ospf-ids-area: networks with the same address and different
# masks. An LSA is identified by the address alone, so all but one of them need a Link
# State ID with host bits set (RFC 2328 appendix E). Source it after ospf-lib.sh.
# shellcheck disable=SC2034

IGP=ospf FAMS=4
WREN_STATICS=()  # the external networks of each side
PEER_STATICS=()
SECOND_STUB=0    # 1: dum1 of both sides runs OSPF as well, in the area of dum0

ids_wren_conf() {
  wren_conf "${WREN_STATICS[@]}"
  (( SECOND_STUB )) || return 0
  printf '[[ospf.interface]]\nname = "dum1"\narea = "%s"\n' "${WREN_STUB_AREA:-$OSPF_AREA}" >>"$CASE_DIR/wren.toml"
}
frr_static() { if (( ${#PEER_STATICS[@]} )); then printf 'ip route %s blackhole\n' "${PEER_STATICS[@]}"; fi; }
ids_peer_conf() {
  local routes=""
  peer_conf
  if [[ "$PEER" == bird ]]; then
    if (( ${#PEER_STATICS[@]} )); then routes="$(printf 'route %s blackhole; ' "${PEER_STATICS[@]}")"; fi
    sed -i "s#route ${PEER_EXT[4]} blackhole;#$routes#" "$CASE_DIR/bird.conf"
    if (( SECOND_STUB )); then sed -i 's#interface "dum0" { stub; };#interface "dum0", "dum1" { stub; };#' "$CASE_DIR/bird.conf"; fi
  elif (( SECOND_STUB )); then
    printf 'interface dum1\n ip ospf area %s\n ip ospf passive\nexit\n' "${PEER_STUB_AREA:-$OSPF_AREA}" >>"$CASE_DIR/frr/frr.conf"
  fi
}
ids_again() {
  igp_peer_kill
  wren_stop
  ids_wren_conf
  ids_peer_conf
  igp_peer_again
  wren_start
}

ids_wren_set() { WREN_STATICS=("$@"); ids_wren_conf; wren_reload; }  # <networks...>
ids_peer_add() {  # <network>
  PEER_STATICS+=("$1")
  if [[ "$PEER" == frr ]]; then frr_conf "ip route $1 blackhole"; else ids_peer_conf; birdc configure; fi >>"$CASE_DIR/peer-ext.log"
}
# Wren crashes and comes back with these external networks. The peer keeps its LSAs.
ids_wren_restart() {  # [networks...]
  kill -KILL "$WREN_PID"
  wren_stop
  WREN_STATICS=("$@")
  ids_wren_conf
  sleep 6
  wren_start
}

ids_at_peer() { local n; for n in "$@"; do in_peer_all 4 "$n" || return 1; done; }
ids_at_wren() { local n; for n in "$@"; do in_wren_rib "$n" && in_wren_fib 4 "$n" || return 1; done; }
# The LSAs of one type that Wren originates for the networks matching a pattern.
ids_of_wren() {  # <type> <ERE for the ID>
  wren_cli show ospf database | grep -E "$1 .*id $2.* adv-router $WREN_RID" || true
}

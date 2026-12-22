# shellcheck shell=bash
# Configuration files for the IS-IS cases, on top of igp.sh. FRR only.
# shellcheck disable=SC2034

ISIS_TYPE=point-to-point         # or broadcast
WREN_LEVEL=l2 PEER_LEVEL=level-2-only   # l1 | l2 | l1l2, level-1 | level-2-only | level-1-2
WREN_AREA=49.0000 PEER_AREA=49.0000
WREN_PRIO=64 PEER_PRIO=64        # DIS election
WREN_AUTH=none PEER_AUTH=none    # text | hmac-md5
WREN_KEY=interop1 PEER_KEY=interop1
PEER_STUB_COST=""                # metric of the peer's dum0
ISIS_LINK2=0                     # 1: a second link, see parallel-lib.sh

wren_conf() {  # [static prefixes to redistribute...]
  local auth="" ifs="\"$WREN_IF\", \"dum0\"" redist=""
  if [[ "$WREN_AUTH" != none ]]; then auth="auth-type = \"$WREN_AUTH\""$'\n'"auth-key = \"$WREN_KEY\""; fi
  if (( ISIS_LINK2 )); then ifs+=", \"wren1\""; fi
  if (( IGP_EXT )); then redist='redistribute = ["static"]'; fi
  cat >"$CASE_DIR/wren.toml" <<CONF
router-id = "$WREN_RID"
$(wren_statics "$@")
$(wren_bfd)
[isis]
enabled = true
$(wren_bfd_on)
interfaces = [$ifs]
system-id = "$(isis_sysid "$WREN_RID")"
area = "$WREN_AREA"
level = "$WREN_LEVEL"
network-type = "$ISIS_TYPE"
priority = $WREN_PRIO
hello-interval = 3
$auth
$redist
CONF
}
isis_sysid() { echo "0000.0000.000${1##*.}"; }  # <router-id>

peer_conf() {
  local i links="$PEER_IF" key="" how=md5
  if (( ISIS_LINK2 )); then links+=" peer1"; fi
  if [[ "$PEER_AUTH" == text ]]; then how=clear; fi
  {
    printf 'frr defaults traditional\nhostname peer\n'
    frr_statics
    frr_bfd
    for i in $links dum0; do
      printf 'interface %s\n' "$i"
      [[ " $FAMS " == *" 4 "* ]] && echo " ip router isis dut"
      [[ " $FAMS " == *" 6 "* ]] && echo " ipv6 router isis dut"
      if [[ $i == dum0 ]]; then echo " isis passive${PEER_STUB_COST:+$'\n' isis metric $PEER_STUB_COST}"; else
        [[ "$ISIS_TYPE" == point-to-point ]] && echo " isis network point-to-point"
        printf ' isis hello-interval 3\n isis hello-multiplier 3\n isis priority %s\n' "$PEER_PRIO"
        [[ "$PEER_AUTH" != none ]] && echo " isis password $how $PEER_KEY"
        if (( IGP_BFD )); then printf ' isis bfd\n isis bfd profile fast\n'; fi
      fi
      echo exit
    done
    cat <<CONF
router isis dut
 net $PEER_AREA.$(isis_sysid "$PEER_RID").00
 is-type $PEER_LEVEL
 metric-style wide
CONF
    if [[ "$PEER_AUTH" != none ]]; then
      key="$how $PEER_KEY authenticate snp validate"
      printf ' area-password %s\n domain-password %s\n' "$key" "$key"
    fi
    if (( IGP_EXT )); then printf ' redistribute ipv4 static level-2\n redistribute ipv6 static level-2\n'; fi
    echo exit
  } >"$CASE_DIR/frr/frr.conf"
}

isis_start() {
  igp_topology
  # shellcheck disable=SC2046
  wren_conf $(wren_ext_prefixes)
  peer_conf
  igp_peer_start
  pcap_start
  wren_start
}

# Start both sides again with the configuration the knobs now describe.
isis_again() {
  igp_peer_kill
  wren_stop
  # shellcheck disable=SC2046
  wren_conf $(wren_ext_prefixes)
  peer_conf
  igp_peer_again
  wren_start
  wait_until 10 "wren answers" wren_cli show routes
}

# Known: the next hop comes from the neighbour's LSP; on a LAN the zero LAN ID stays.
ISIS_NEXTHOP="Wren takes the next hop from the interface addresses in the neighbour's LSP and not from its Hellos, or keeps an all-zero LAN ID and has no path: no route can be installed"
isis_no_nexthop() { not out_has "via 10\\.0\\.[01]\\.[23] .*proto isis" wren_cli show routes; }

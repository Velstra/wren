# shellcheck shell=bash
# Configuration files for the OSPF cases, on top of igp.sh. A case sets the knobs
# and gets wren_conf and peer_conf for OSPFv2 (IGP=ospf) or OSPFv3 (IGP=ospf3).
# shellcheck disable=SC2034

OSPF_TYPE=point-to-point   # or broadcast
WREN_PRIO=1 PEER_PRIO=1    # DR election
OSPF_AUTH=none             # text | md5 (OSPFv2), hmac-sha256 (OSPFv3)
WREN_KEY=interop1 PEER_KEY=interop1
OSPF_BFD=0
OSPF_LINK2=0               # 1: a second link, see parallel-lib.sh
OSPF_AREA=0.0.0.0          # the area of the link
OSPF_AREA_KIND=""          # stub | nssa: what the link's area is
WREN_STUB_AREA=""          # area of dum0, if it is not the link's
PEER_STUB_AREA=""
PEER_ASBR=1                # 0: the peer keeps its static route to itself
PEER_STUB_COST=""          # cost of the peer's dum0
PEER_STUBNET=""            # BIRD: a prefix to announce without an interface for it
# OSPFv2 runs with short timers. Wren has no timer options for OSPFv3, which runs
# with the RFC defaults (10 s and 40 s) on both sides.
OSPF_HELLO=2 OSPF_DEAD=10

wren_conf() {  # [static prefixes to redistribute...]
  local timers="" area_kind="" auth="" bfd="" redist="" ifs
  if [[ "$IGP" == ospf ]]; then
    timers="hello-interval = $OSPF_HELLO"$'\n'"dead-interval = $OSPF_DEAD"
    [[ -n "$OSPF_AREA_KIND" ]] && area_kind="$OSPF_AREA_KIND-areas = [\"$OSPF_AREA\"]"
    redist='redistribute = ["static"]'
  else
    redist='redistribute-static = true'
  fi
  if [[ "$OSPF_AUTH" != none ]]; then
    auth="auth-type = \"$OSPF_AUTH\""$'\n'"auth-key = \"$WREN_KEY\""
  fi
  if (( OSPF_BFD )); then bfd="bfd = true"; fi
  if (( ! IGP_EXT )); then redist=""; fi
  ifs="[[$IGP.interface]]
name = \"$WREN_IF\"
area = \"$OSPF_AREA\"
[[$IGP.interface]]
name = \"${WREN_STUB_IF:-dum0}\"
area = \"${WREN_STUB_AREA:-$OSPF_AREA}\""
  if (( OSPF_LINK2 )); then ifs+=$'\n'"[[$IGP.interface]]
name = \"wren1\"
area = \"$OSPF_AREA\""; fi
  cat >"$CASE_DIR/wren.toml" <<CONF
router-id = "$WREN_RID"
$(wren_statics "$@")
[bfd]
min-tx = 200
min-rx = 200
detect-mult = 3
[$IGP]
enabled = true
network-type = "$OSPF_TYPE"
router-priority = $WREN_PRIO
$timers
$area_kind
$auth
$bfd
$redist
$ifs
CONF
}

peer_conf() {
  case "$PEER/$IGP" in
    frr/ospf) frr_ospf_conf >"$CASE_DIR/frr/frr.conf" ;;
    frr/ospf3) frr_ospf3_conf >"$CASE_DIR/frr/frr.conf" ;;
    bird/*) bird_ospf_conf >"$CASE_DIR/bird.conf" ;;
  esac
}

ospf_peer_links() { echo "$PEER_IF"; if (( OSPF_LINK2 )); then echo peer1; fi; }

frr_head() {
  printf 'frr defaults traditional\nhostname peer\n'
  frr_statics
  if (( OSPF_BFD )); then
    printf 'bfd\n profile fast\n  receive-interval 200\n  transmit-interval 200\n  detect-multiplier 3\n exit\nexit\n'
  fi
}

frr_ospf_conf() {
  local auth="" i
  case "$OSPF_AUTH" in
    text) auth=" ip ospf authentication"$'\n'" ip ospf authentication-key $PEER_KEY" ;;
    md5) auth=" ip ospf authentication message-digest"$'\n'" ip ospf message-digest-key 1 md5 $PEER_KEY" ;;
  esac
  frr_head
  for i in $(ospf_peer_links); do cat <<CONF; done
interface $i
 ip ospf area $OSPF_AREA
 ip ospf network $OSPF_TYPE
 ip ospf hello-interval $OSPF_HELLO
 ip ospf dead-interval $OSPF_DEAD
 ip ospf priority $PEER_PRIO
$auth
$( (( OSPF_BFD )) && printf ' ip ospf bfd\n ip ospf bfd profile fast\n')
exit
CONF
  cat <<CONF
interface ${PEER_STUB_IF:-dum0}
 ip ospf area ${PEER_STUB_AREA:-$OSPF_AREA}
 ip ospf passive
${PEER_STUB_COST:+ ip ospf cost $PEER_STUB_COST}
exit
router ospf
 ospf router-id $PEER_RID
$( [[ -n "$OSPF_AREA_KIND" ]] && echo " area $OSPF_AREA $OSPF_AREA_KIND")
$( (( IGP_EXT && PEER_ASBR )) && echo " redistribute static")
exit
CONF
}

frr_ospf3_conf() {
  local i
  frr_head
  for i in $(ospf_peer_links); do cat <<CONF; done
interface $i
 ipv6 ospf6 area $OSPF_AREA
 ipv6 ospf6 network $OSPF_TYPE
 ipv6 ospf6 priority $PEER_PRIO
$( [[ "$OSPF_AUTH" != none ]] && echo " ipv6 ospf6 authentication key-id 1 hash-algo hmac-sha-256 key $PEER_KEY")
$( (( OSPF_BFD )) && printf ' ipv6 ospf6 bfd profile fast\n')
exit
CONF
  cat <<CONF
interface ${PEER_STUB_IF:-dum0}
 ipv6 ospf6 area ${PEER_STUB_AREA:-$OSPF_AREA}
 ipv6 ospf6 passive
${PEER_STUB_COST:+ ipv6 ospf6 cost $PEER_STUB_COST}
exit
router ospf6
 ospf6 router-id $PEER_RID
$( (( IGP_EXT )) && echo " redistribute static")
exit
CONF
}

bird_ospf_conf() {
  local type=ptp auth="" v=v2 chan=ipv4 timers
  [[ "$OSPF_TYPE" == broadcast ]] && type=broadcast
  timers="hello $OSPF_HELLO; dead $OSPF_DEAD;"
  if [[ "$IGP" == ospf3 ]]; then v=v3 chan=ipv6 timers="hello 10; dead 40;"; fi
  case "$OSPF_AUTH" in
    text) auth="authentication simple; password \"$PEER_KEY\";" ;;
    md5) auth="authentication cryptographic; password \"$PEER_KEY\" { id 1; };" ;;
    hmac-sha256) auth="authentication cryptographic; password \"$PEER_KEY\" { id 1; algorithm hmac sha256; };" ;;
  esac
  bird_base
  if (( OSPF_BFD )); then
    echo "protocol bfd { interface \"$PEER_IF\" { min rx interval 200 ms; min tx interval 200 ms; multiplier 3; }; }"
  fi
  cat <<CONF
protocol ospf $v dut {
  $chan { import all; export $( ((PEER_ASBR)) && echo "where source = RTS_STATIC" || echo none); };
  area $OSPF_AREA {
    $( [[ -n "$OSPF_AREA_KIND" ]] && echo "$OSPF_AREA_KIND; summary yes;")
    interface $(ospf_peer_links | sed 's/.*/"&"/' | paste -sd,) {
      type $type; $timers priority $PEER_PRIO; $auth
      $( (( OSPF_BFD )) && echo "bfd on;")
    };
    $( [[ -z "$PEER_STUB_AREA" && -z "$PEER_STUBNET" ]] && echo "interface \"${PEER_STUB_IF:-dum0}\" { stub; ${PEER_STUB_COST:+cost $PEER_STUB_COST;} };")
    $( [[ -n "$PEER_STUBNET" ]] && echo "stubnet $PEER_STUBNET;")
  };
  $( [[ -n "$PEER_STUB_AREA" ]] && echo "area $PEER_STUB_AREA { interface \"${PEER_STUB_IF:-dum0}\" { stub; }; };")
}
CONF
}

ospf_start() {  # [extra FRR daemons]
  igp_topology
  # shellcheck disable=SC2046
  wren_conf $(wren_ext_prefixes)
  peer_conf
  igp_peer_start "$@"
  pcap_start
  wren_start
}

# Start both sides again with the configuration the knobs now describe.
ospf_again() {
  igp_peer_kill
  wren_stop
  # shellcheck disable=SC2046
  wren_conf $(wren_ext_prefixes)
  peer_conf
  igp_peer_again
  wren_start
  wait_until 10 "wren answers" wren_cli show routes
}

# Who is DR, as both sides see it: `ospf_dr <router-id of the DR> <address of the DR>`.
ospf_dr() {
  if [[ "$IGP" == ospf ]]; then
    out_has " dr ${2//./\\.}( |\$)" wren_cli show ospf interfaces || return 1
  else
    out_has " dr ${1//./\\.}( |\$)" wren_cli show ospf3 interfaces || return 1
  fi
  local state=DR
  [[ "$1" == "$WREN_RID" ]] || state=Backup
  if [[ "$PEER" == frr ]]; then
    if [[ "$IGP" == ospf ]]; then
      out_has "^${WREN_RID//./\\.} .*Full/$state" vtysh -c "show ip ospf neighbor"
    else
      out_has "^DR: ${1//./\\.} |DR: ${1//./\\.}" vtysh -c "show ipv6 ospf6 interface $PEER_IF"
    fi
  else
    [[ $state == Backup ]] && state=BDR
    out_has "^${WREN_RID//./\\.}.*Full/$state" birdc show ospf neighbors dut
  fi
}
ospf_dr_round() {  # wren-dr|peer-dr <seconds>
  local side dr="$PEER_RID" addr=10.0.0.2
  if [[ "$1" == wren-dr ]]; then dr="$WREN_RID" addr=10.0.0.1; fi
  igp_converged "$1" "$2"
  check_within 10 "$1-elected" "both sides name $dr as the DR" ospf_dr "$dr" "$addr"
  for side in peer wren; do
    igp_link_flap "$side"
    require_within "$2" "$1-flap-$side" "link down for 3 s at $side: routes and forwarding return" igp_routes_back
  done
  check_within 20 "$1-again" "after the flaps both sides are adjacent and name a DR" adjacent
}

# Who is DR on a LAN of three, as Wren and <member> see it.
ospf_lan_dr() {  # <router-id> <member that is asked too: peer|third>
  if [[ "$IGP" == ospf ]]; then out_has "^$WREN_IF .* dr ${1//./\\.}( |\$)" wren_cli show ospf interfaces || return 1
  else out_has "^$WREN_IF .* dr ${1//./\\.}( |\$)" wren_cli show ospf3 interfaces || return 1; fi
  if [[ "$PEER" == bird ]]; then out_has "Designated router \(ID\): ${1//./\\.}\$" "as_$2" birdc show ospf interface dut "\"$PEER_IF\""
  elif [[ "$IGP" == ospf ]]; then out_has "Designated Router \(ID\) ${1//./\\.}[ ,]" "as_$2" vtysh -c "show ip ospf interface $PEER_IF"
  else out_has "DR: ${1//./\\.} " "as_$2" vtysh -c "show ipv6 ospf6 interface $PEER_IF"; fi
}
# The peer has the highest priority, then the third router, then Wren.
ospf_lan_up() {  # <seconds to converge>
  require_within "$1" up "three routers: Wren has the routes of both and forwards" lan_complete
  check_within 5 up-dr "the peer is DR" ospf_lan_dr "$PEER_RID" third
  igp_snapshot up
}
ospf_lan_crash() {  # <seconds to converge> <seconds to notice a dead router>
  igp_peer_kill
  check_within "$2" dr-dead "the DR crashed: its network left Wren's RIB and FIB" lan_without peer
  check_within "$2" dr-dead-new "the DR crashed: the backup, the third router, is DR" ospf_lan_dr "$THIRD_RID" third
  check_within 20 dr-dead-third "the DR crashed: Wren and the third router have their routes" lan_with third
  igp_snapshot dr-dead
  igp_peer_again
  require_within "$1" dr-back "the old DR is back: all routes are there" lan_complete
  if [[ "$PEER/$IGP" == frr/ospf3 ]]; then
    # FRR's ospf6d takes the role again, also on a LAN of three FRR routers: when it hears
    # that there is a backup, it elects itself before the others have heard it.
    check_within 20 dr-back-again "the old DR is back: it is DR again, for everybody" \
      eval 'ospf_lan_dr "$PEER_RID" peer && ospf_lan_dr "$PEER_RID" third'
  else
    check_within 5 dr-back-same "the old DR is back: the third router stays DR" ospf_lan_dr "$THIRD_RID" peer
  fi
}
# Cut a router off without killing it: each side has a DR of its own then, and when
# the LAN is whole again one of the two has to give way.
ospf_lan_split() {  # <peer|third> <the other one> <seconds to converge> <seconds to notice>
  lan_cut "${1/peer/$PEER_IF}"
  check_within "$4" cut "the DR is cut off: its network left Wren's RIB and FIB" lan_without "$1"
  check_within "$4" cut-rest "the DR is cut off: Wren and the other router have their routes" lan_with "$2"
  igp_snapshot cut
  lan_heal "${1/peer/$PEER_IF}"
  require_within "$3" heal "the LAN is whole again: all routes are there" lan_complete
  check_within 20 heal-dr "the LAN is whole again: everybody names the same DR" ospf_lan_one_dr
  igp_snapshot heal
}
ospf_lan_one_dr() {
  local r
  for r in "$WREN_RID" "$PEER_RID" "$THIRD_RID"; do
    if ospf_lan_dr "$r" peer && ospf_lan_dr "$r" third; then return 0; fi
  done
  return 1
}

# Authentication: a round with the given scheme and key on Wren's side.
ospf_auth_round() {  # <phase> <type> <wren key>
  OSPF_AUTH="$2" WREN_KEY="$3"
  ospf_again
  if [[ "$1" != *-wrong ]]; then igp_converged "$1" 40; return; fi
  check_never 20 "$1-adj" "different keys: no adjacency" wren_adj
  check "$1-adj-peer" "different keys: none at the peer either" not peer_adj
  check "$1-rib" "different keys: nothing in Wren's RIB" not in_wren_rib "${PEER_NET[$FAMS]}"
  check "$1-peer" "different keys: nothing at the peer" not in_peer_rib "$FAMS" "${WREN_NET[$FAMS]}"
  igp_snapshot "$1"
}

ospf_big_ping() {
  local size=8972
  [[ "$FAMS" == 6 ]] && size=8952
  ping -"$FAMS" -M "do" -s "$size" -c 1 -W 1 -I "${WREN_ADDR[$FAMS]}" "${PEER_ADDR[$FAMS]}"
}

in_peer_default() {
  in_peer_fib 4 default || return 1
  if [[ "$PEER" == frr ]]; then
    out_has 'N IA 0\.0\.0\.0/0' vtysh -c "show ip ospf route"
  else
    out_has '0\.0\.0\.0/0' birdc show route 0.0.0.0/0
  fi
}
ospf_peer_type5() {  # <network>
  if [[ "$PEER" == frr ]]; then
    out_has "Link State ID: ${1//./\\.}" vtysh -c "show ip ospf database external"
  else
    # BIRD prints type 5 as 0005 and type 7 as 2007.
    out_has "^ *0005 +${1//./\\.}" birdc show ospf lsadb type 5 dut
  fi
}

# Both sides run OSPF on `lo` and must learn each other's address there.
ospf_loopback_case() {
  local f="$FAMS" len=32
  [[ $f == 6 ]] && len=128
  igp_topology
  ip addr add 10.255.0.1/32 dev lo
  ip -6 addr add 2001:db8:255::1/128 dev lo
  in_peer ip addr add 10.255.0.2/32 dev lo
  in_peer ip -6 addr add 2001:db8:255::2/128 dev lo
  local -A mine=([4]=10.255.0.1 [6]=2001:db8:255::1) theirs=([4]=10.255.0.2 [6]=2001:db8:255::2)
  # BIRD runs OSPFv3 only on interfaces with a link-local address, which lo has not.
  [[ $f == 6 ]] && PEER_STUBNET="${theirs[6]}/128"
  wren_conf
  peer_conf
  igp_peer_start
  pcap_start
  wren_start
  require_within 60 adj "adjacency complete on both sides" adjacent
  check_within 20 lo-wren "Wren: ${theirs[$f]}/$len in the FIB" in_wren_fib "$f" "${theirs[$f]}"
  check_within 20 lo-peer "peer: ${mine[$f]}/$len in RIB and FIB" in_peer_all "$f" "${mine[$f]}/$len"
  check_within 5 lo-fwd "pings between the loopback addresses, both directions" \
    ospf_ping_pair "${mine[$f]}" "${theirs[$f]}"
  if [[ $f == 4 ]]; then
    check lo-no-127 "the peer has no 127.0.0.0/8 from Wren" not in_peer_lsdb_127
  else
    check lo-no-1 "the peer has no ::1 from Wren" not in_peer_rib 6 ::1/128
  fi
  igp_snapshot up
  interop_finish
}
ospf_ping_pair() { ping_from "$1" "$2" && peer_ping "$2" "$1"; }
in_peer_lsdb_127() {
  if [[ "$PEER" == frr ]]; then
    out_has '127\.0\.0\.0' vtysh -c "show ip ospf database router $WREN_RID"
  else
    out_has '127\.0\.0\.0/8' birdc show ospf state all dut
  fi
}

# Known: Wren does not notice that an interface is down (RFC 2328 sections 9.2 and 10.2).
OSPF_LINK_DOWN="Wren does not react when an interface goes down: the neighbour on it stays Full until the dead interval ends (OSPFv3: 40 s)"
ospf_link_down_stays() {  # both neighbours are still Full 5 s after the link went down
  [[ "$(grep -c 'state Full' "$CASE_DIR/down-wren-neighbors.txt")" == 2 ]]
}

# Wren restarts right after a crash with other external metrics and without its second
# external network. Both directions of the metric: the checksum decides which copy is newer.
ospf_restart_changed() {  # <seconds to converge>
  local f metric gone
  f="$FAMS"
  gone=10.11.7.0/24
  if [[ $f == 6 ]]; then gone=2001:db8:11:7::/64; fi
  ospf_restart_conf 20 "${WREN_EXT[$f]}" "$gone"
  igp_topology
  peer_conf
  igp_peer_start
  pcap_start
  wren_start
  require_within "$1" first "Wren's two external networks at the peer" eval "in_peer_all $f ${WREN_EXT[$f]} && in_peer_all $f $gone"
  check_within 10 first-metric "the peer has metric 20" ospf_peer_metric "$f" "${WREN_EXT[$f]}" 20
  for metric in 30 7 29; do
    sleep 6 # longer than MinLSArrival, and the peer's copies get older than the new ones
    ospf_restart_conf "$metric" "${WREN_EXT[$f]}"
    kill -KILL "$WREN_PID"
    wren_stop
    wren_start
    check_within "$1" "metric-$metric" "restarted with metric $metric: the peer has it" ospf_peer_metric "$f" "${WREN_EXT[$f]}" "$metric"
    check_within "$1" "gone-$metric" "restarted without $gone: it left the peer's RIB and FIB" gone_from_peer "$f" "$gone"
    igp_snapshot "metric-$metric"
    # Back to two networks for the next round.
    ospf_restart_conf "$metric" "${WREN_EXT[$f]}" "$gone"
    wren_reload
    check_within 20 "back-$metric" "$gone is announced again" in_peer_all "$f" "$gone"
  done
}
ospf_restart_conf() {  # <metric> <networks...>
  local metric="$1"
  shift
  wren_conf "$@"
  sed -i "s/^redistribute.*static.*/&\nredistribute-metric = $metric/" "$CASE_DIR/wren.toml"
}
ospf_peer_metric() {  # <4|6> <prefix> <metric>
  local v=ip
  if [[ $1 == 6 ]]; then v=ipv6; fi
  if [[ "$PEER" == frr ]]; then out_has "metric $3([^0-9]|\$)" vtysh -c "show $v route $2"
  else out_has "/$3\\)" birdc show route "$2"; fi
}

# Only one direction of the link fails: Wren's packets get lost, the peer's still arrive.
# The peer notices after the dead interval and says so in its Hellos (1-Way). For Wren the
# dead interval never ends.
ospf_one_way_case() {  # <seconds after which the peer notices>
  local f="$FAMS"
  ospf_start
  require_within 60 up "both sides have each other's routes" igp_routes_back
  igp_snapshot up
  nft add table inet interop
  nft add chain inet interop out '{ type filter hook output priority 0; }'
  nft add rule inet interop out oifname "$WREN_IF" meta l4proto 89 drop
  require_within "$1" lost-peer "Wren's packets get lost: the peer drops the adjacency" not peer_adj
  check_within 15 lost-state "Wren is not Full any more" not wren_adj
  check_within 3 lost-wren "Wren: ${PEER_NET[$f]} and ${PEER_EXT[$f]} left RIB and FIB" \
    eval "gone_from_wren $f ${PEER_NET[$f]} && gone_from_wren $f ${PEER_EXT[$f]}"
  igp_snapshot lost
  nft delete table inet interop
  check_within 60 back "the packets arrive again: all routes return" igp_routes_back
  igp_snapshot back
}

# A planned graceful restart of FRR (RFC 3623), with Wren and a third router as helpers.
# The configuration also gives FRR an opaque LSA of its own (RFC 5250).
ospf_gr_conf() {
  sed -i 's/^router ospf$/&\n capability opaque\n router-info area\n graceful-restart grace-period 60\n graceful-restart helper enable/' \
    "$CASE_DIR/frr/frr.conf"
}
ospf_helper_says() { grep -q "graceful-restart helper: .*$1" "$CASE_DIR/wren.log"; }
# The peer announces the restart, goes on sending Hellos until it is stopped, and comes back
# within the grace period. Wren must not touch its routes to <network...> meanwhile.
ospf_planned_restart() {  # <network...>
  local monitor net
  check opaque "the peer has an opaque LSA of area scope" \
    out_has "Opaque-Type 4" vtysh -c "show ip ospf database opaque-area"
  igp_snapshot up
  ip -ts monitor route >"$CASE_DIR/route-changes.txt" & monitor=$!
  vtysh -c "graceful-restart prepare ip ospf"
  check_within 5 helper "Wren enters helper mode" ospf_helper_says "entering helper mode"
  sleep $(( 2 * OSPF_HELLO + 1 ))  # Hellos before the stop are not the return
  check helper-stays "Wren is still the helper" not ospf_helper_says "exiting helper mode"
  frr_kill ospfd TERM
  sleep 2
  # The daemon has to know at its start that it restarts gracefully, so it reads its part of
  # the configuration itself. vtysh would apply it too late.
  sed -n -e '/^router ospf$/,/^exit/p' -e '/^interface/,/^exit/p' "$CASE_DIR/frr/frr.conf" \
    >"$CASE_DIR/frr/ospfd.conf"
  frr_daemon ospfd -f "$CASE_DIR/frr/ospfd.conf"
  check_within 40 helper-ends "the peer is back: Wren leaves helper mode" ospf_helper_says "exiting helper mode"
  sleep 5
  kill "$monitor"
  wait "$monitor" 2>/dev/null || true
  check complete "the restart is over before the grace period" not ospf_helper_says "grace period expired"
  for net in "$@"; do
    check "kept-$net" "Wren never touched its route to $net" not grep -qF "$net" "$CASE_DIR/route-changes.txt"
  done
}
# The same with three routers on a LAN, where the peer is <role>.
ospf_planned_restart_lan() {  # dr|backup|other
  local dr
  IGP=ospf FAMS=4 IGP_EXT=0 OSPF_TYPE=broadcast
  # Not the addresses: on a LAN a neighbour is known by its address, a Grace-LSA by its
  # router ID, and to mix them up would go unnoticed.
  WREN_RID=192.0.2.1 PEER_RID=192.0.2.2 THIRD_RID=192.0.2.3
  case "$1" in
    dr) PEER_PRIO=100 THIRD_PRIO=50 WREN_PRIO=10 dr="$PEER_RID" ;;
    backup) THIRD_PRIO=100 PEER_PRIO=50 WREN_PRIO=10 dr="$THIRD_RID" ;;
    other) WREN_PRIO=100 THIRD_PRIO=50 PEER_PRIO=10 dr="$WREN_RID" ;;
  esac
  LAN_CONF_HOOK=ospf_gr_conf
  lan_start
  require_within 60 up "three routers: Wren has the routes of both and forwards" lan_complete
  check_within 5 up-dr "the DR is $dr" ospf_lan_dr "$dr" third
  ospf_planned_restart "${PEER_NET[4]}" "${THIRD_NET[4]}"
  require_within 20 back "three routers: Wren has the routes of both and forwards" lan_complete
  check_within 5 back-dr "the DR is still $dr" ospf_lan_dr "$dr" third
  igp_snapshot back
}

# The designated router gives up its role, by a priority of 0, and stays up. Nobody comes or
# goes, so the others learn it from the Hellos alone.
ospf_lan_resign() {  # <seconds to converge>
  if [[ "$PEER" == bird ]]; then
    sed -i "s/priority $PEER_PRIO;/priority 0;/" "$CASE_DIR/bird.conf"
    birdc configure
  elif [[ "$IGP" == ospf ]]; then vtysh -c "configure terminal" -c "interface $PEER_IF" -c "ip ospf priority 0"
  else vtysh -c "configure terminal" -c "interface $PEER_IF" -c "ipv6 ospf6 priority 0"; fi
  check_within "$1" resign-dr "the DR resigned: the third router is DR" ospf_lan_dr "$THIRD_RID" peer
  check_within "$1" resign "the DR resigned: Wren has the routes of both and forwards" lan_complete
  igp_snapshot resign
}

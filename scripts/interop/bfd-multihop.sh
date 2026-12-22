#!/usr/bin/env bash
# Interop case: multihop BFD (RFC 5883) driving BGP against an independent peer's
# implementation (FRR bfdd, BIRD's bfd protocol), with a router in between.
#
#   Wren --10.0.1.0/24-- router --10.0.2.0/24-- peer     also 2001:db8:1::/64, :2::/64
#   Wren --------------10.0.9.0/24------------- peer     a second, direct link, 2001:db8:9::/64
#
# Six sessions, both ends at 200 ms x 3 with a BGP hold time of 90 s:
#   ibgp4, ibgp6  between loopbacks, no multihop setting anywhere
#   ebgp4, ebgp6  between loopbacks, multihop 2; ebgp4 is authenticated with BIRD
#   direct4       iBGP over the direct link: single-hop with FRR. BIRD runs multihop BFD
#                 for every iBGP session that is not `direct`, so Wren is told to as well.
#   direct6       iBGP over the direct link, `direct` in BIRD: single-hop with both.
#
#   1. up:      all of them Established and BFD Up on both ends, of the kind above.
#   2. down:    the peer's BFD packets are dropped at its egress, and new TCP connections,
#               so that BGP does not come back meanwhile. BFD and BGP go down within
#               seconds, and the peer's route leaves Wren's RIB.
#   3. recover: the drop is removed and everything comes back.
#   4. remove:  a reload takes BFD away from all neighbours in Wren. The peer is told, so it
#               keeps the BGP sessions. The next reload gives them BFD again.
#   5. flap:    each of the router's links goes down and up. Every session that comes back
#               must stay Up. FLAPS says how often per side (default 3).
#
# Usage: bash scripts/interop/bfd-multihop.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main bfd-multihop "$@"
interop_require_peer
FLAPS="${FLAPS:-3}"

# wren_neighbor ADDRESS REMOTE-AS UPDATE-SOURCE [MORE]
wren_neighbor() {
  printf '[[bgp.neighbor]]\naddress = "%s"\nremote-as = %s\nupdate-source = "%s"\nbfd = true\n%b' "$1" "$2" "$3" "${4:-}"
}
limit=""; direct=""; auth=""
# BIRD sends with the system's default TTL, which says nothing about the distance.
[[ "$PEER" == frr ]] && limit='bfd-min-ttl = 254\n'
if [[ "$PEER" == bird ]]; then
  direct='bfd-multihop = true\n'
  # FRR has no BFD authentication.
  auth='bfd-auth-type = "meticulous-sha1"\nbfd-auth-key-id = 1\nbfd-auth-key = "interop"\n'
fi
{
  cat <<EOF
router-id = "10.11.0.1"
[bfd]
min-tx = 200
min-rx = 200
[bfd.multihop]
min-tx = 200
min-rx = 200
[bgp]
enabled             = true
local-as            = 65001
hold-time           = 90
ebgp-require-policy = false
EOF
  wren_neighbor 10.22.0.1 65001 10.11.0.1
  wren_neighbor 2001:db8:22::1 65001 2001:db8:11::1
  wren_neighbor 10.22.1.1 65002 10.11.1.1 "ebgp-multihop = 2\n$limit$auth"
  wren_neighbor 2001:db8:22:1::1 65002 2001:db8:11:1::1 "ebgp-multihop = 2\n$limit"
  wren_neighbor 10.0.9.2 65001 10.0.9.1 "$direct"
  wren_neighbor 2001:db8:9::2 65001 2001:db8:9::1
} >"$CASE_DIR/wren.toml"

# --- topology --------------------------------------------------------------------
unshare -n sleep infinity & PEER_PID=$!
unshare -n sleep infinity & ROUTER_PID=$!
in_router() { nsenter -t "$ROUTER_PID" -n -- "$@"; }
sleep 0.5
ip link add "$WREN_IF" type veth peer name rw netns "$ROUTER_PID"
in_router ip link add rp type veth peer name "$PEER_IF" netns "$PEER_PID"
ip link add wren1 type veth peer name peer1 netns "$PEER_PID"
in_router sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
in_router sysctl -qw net.ipv6.conf.rw.keep_addr_on_down=1 net.ipv6.conf.rp.keep_addr_on_down=1

ip addr add 10.0.1.1/24 dev "$WREN_IF"; ip addr add 2001:db8:1::1/64 dev "$WREN_IF" nodad
in_router ip addr add 10.0.1.2/24 dev rw; in_router ip addr add 2001:db8:1::2/64 dev rw nodad
in_peer ip addr add 10.0.2.1/24 dev "$PEER_IF"; in_peer ip addr add 2001:db8:2::1/64 dev "$PEER_IF" nodad
in_router ip addr add 10.0.2.2/24 dev rp; in_router ip addr add 2001:db8:2::2/64 dev rp nodad
ip addr add 10.0.9.1/24 dev wren1; ip addr add 2001:db8:9::1/64 dev wren1 nodad
in_peer ip addr add 10.0.9.2/24 dev peer1; in_peer ip addr add 2001:db8:9::2/64 dev peer1 nodad
for a in 10.11.0.1/32 10.11.1.1/32 2001:db8:11::1/128 2001:db8:11:1::1/128; do ip addr add "$a" dev lo; done
for a in 10.22.0.1/32 10.22.1.1/32 10.22.2.1/32 2001:db8:22::1/128 2001:db8:22:1::1/128; do
  in_peer ip addr add "$a" dev lo
done
in_peer ip link set lo up
ip link set "$WREN_IF" up; ip link set wren1 up
in_peer ip link set "$PEER_IF" up; in_peer ip link set peer1 up

# The routes of a link are gone after it was down.
link_up() {  # rw|rp
  in_router ip link set "$1" up
  if [[ "$1" == rw ]]; then
    in_router ip route replace 10.11.0.0/16 via 10.0.1.1
    in_router ip route replace 2001:db8:11::/48 via 2001:db8:1::1
  else
    in_router ip route replace 10.22.0.0/16 via 10.0.2.1
    in_router ip route replace 2001:db8:22::/48 via 2001:db8:2::1
  fi
}
link_up rw; link_up rp
ip route add 10.22.0.0/16 via 10.0.1.2; ip route add 2001:db8:22::/48 via 2001:db8:1::2
in_peer ip route add 10.11.0.0/16 via 10.0.2.2
in_peer ip route add 2001:db8:11::/48 via 2001:db8:2::2

# --- the peer --------------------------------------------------------------------
if [[ "$PEER" == frr ]]; then
  # frr_neighbor ADDRESS UPDATE-SOURCE [ebgp]
  frr_neighbor() {
    echo " neighbor $1 remote-as 65001"
    if [[ -n "${3:-}" ]]; then
      echo " neighbor $1 local-as 65002 no-prepend replace-as"
      echo " neighbor $1 ebgp-multihop 2"
    fi
    echo " neighbor $1 update-source $2"
    echo " neighbor $1 timers connect 5"
    echo " neighbor $1 bfd profile fast"
  }
  {
    cat <<EOF
frr defaults traditional
hostname peer
bfd
 profile fast
  receive-interval 200
  transmit-interval 200
  detect-multiplier 3
 exit
exit
router bgp 65001
 bgp router-id 10.22.0.1
 no bgp ebgp-requires-policy
 timers bgp 30 90
EOF
    frr_neighbor 10.11.0.1 10.22.0.1
    frr_neighbor 2001:db8:11::1 2001:db8:22::1
    frr_neighbor 10.11.1.1 10.22.1.1 ebgp
    frr_neighbor 2001:db8:11:1::1 2001:db8:22:1::1 ebgp
    frr_neighbor 10.0.9.1 10.0.9.2
    frr_neighbor 2001:db8:9::1 2001:db8:9::2
    cat <<EOF
 address-family ipv4 unicast
  network 10.22.2.1/32
 exit-address-family
EOF
  } >"$CASE_DIR/frr/frr.conf"
  frr_start bfdd bgpd
else
  # bird_neighbor NAME ADDRESS LOCAL LOCAL-AS CHANNEL [MORE]
  bird_neighbor() {
    cat <<EOF
protocol bgp $1 {
  local $3 as $4;
  neighbor $2 as 65001;
  hold time 90; connect retry time 5; error wait time 5, 10;
  ${7:-bfd on;}
  ${6:-}
  $5 { import none; export where source = RTS_DEVICE; };
}
EOF
  }
  {
    cat <<EOF
log "$CASE_DIR/bird.log" all;
router id 10.22.0.1;
protocol device {}
protocol direct { ipv4; interface "lo"; }
protocol bfd {
  interface "peer1" { min rx interval 200 ms; min tx interval 200 ms; multiplier 3; };
  multihop { min rx interval 200 ms; min tx interval 200 ms; multiplier 3; };
}
EOF
    bird_neighbor ibgp4 10.11.0.1 10.22.0.1 65001 ipv4
    bird_neighbor ibgp6 2001:db8:11::1 2001:db8:22::1 65001 ipv6
    bird_neighbor ebgp4 10.11.1.1 10.22.1.1 65002 ipv4 "multihop 2;" \
      'bfd { authentication meticulous keyed sha1; password "interop" { id 1; }; };'
    bird_neighbor ebgp6 2001:db8:11:1::1 2001:db8:22:1::1 65002 ipv6 "multihop 2;"
    bird_neighbor direct4 10.0.9.1 10.0.9.2 65001 ipv4
    bird_neighbor direct6 2001:db8:9::1 2001:db8:9::2 65001 ipv6 "direct;"
  } >"$CASE_DIR/bird.conf"
  bird_start
fi

# --- what is checked -------------------------------------------------------------
up_multi() { wren_cli show bfd | grep -cE ' Up .* multi ' || true; }
up_all() { wren_cli show bfd | grep -cE ' Up ' || true; }
bfd_up_wren() { [[ "$(up_all)" == 6 ]]; }
bgp_up_wren() { [[ "$(wren_cli show bgp neighbors | grep -c Established)" == 6 ]]; }
bgp_down_wren() { ! wren_cli show bgp neighbors | grep -q Established; }
kinds_wren() { [[ "$(up_multi)" == "$1" ]]; }
bfd_up_peer() {
  if [[ "$PEER" == frr ]]; then
    [[ "$(vtysh -c 'show bfd peers' | grep -c 'Status: up')" == 6 ]]
  else
    [[ "$(birdc show bfd sessions | grep -cE ' Up ')" == 6 ]]
  fi
}
route_in_rib() { wren_cli show bgp | grep -q '10\.22\.2\.1/32'; }
route_gone() { ! route_in_rib; }
bfd_downs() {
  grep -cE 'BFD detection time expired|BFD session state change.*"Down"[^"]*$' "$CASE_DIR/wren.log" || true
}
save() {
  wren_cli show bfd >"$CASE_DIR/$1-wren-show-bfd.txt"
  if [[ "$PEER" == frr ]]; then vtysh -c "show bfd peers"; else birdc show bfd sessions; fi \
    >"$CASE_DIR/$1-peer-show-bfd.txt" || true
}

pcap_start
wren_start
[[ "$PEER" == frr ]] && multi=4 || multi=5

# --- 1. up -----------------------------------------------------------------------
check_within 30 up-bgp "Wren: six BGP sessions Established" bgp_up_wren
check_within 15 up-bfd "Wren: six BFD sessions Up" bfd_up_wren
check_within 10 up-bfd-peer "peer: six BFD sessions Up" bfd_up_peer
check up-kinds "Wren: $multi of them are multihop" kinds_wren "$multi"
check_within 10 up-rib "Wren RIB: 10.22.2.1/32" route_in_rib
save up

# --- 2. the peer's BFD goes silent -------------------------------------------------
in_peer nft add table inet interop
in_peer nft add chain inet interop out '{ type filter hook output priority 0; }'
in_peer nft add rule inet interop out udp dport '{ 3784, 4784 }' drop
# Established sessions are not touched, but none can start: BGP does not wait for BFD, and
# would be back before the last session is down.
in_peer nft add rule inet interop out tcp flags '&' syn == syn drop
t0=$(date +%s%3N)
wait_until 6 "Wren tears BGP down" bgp_down_wren || true
t_bgp=$(( $(date +%s%3N) - t0 ))
echo "bgp_down_ms=$t_bgp (BGP hold time 90000 ms)" | tee "$CASE_DIR/timing.txt"
check down-bfd "Wren: no BFD session Up" test "$(up_all)" -eq 0
check down-bgp "Wren: all BGP sessions torn down within 4 s (${t_bgp} ms)" test "$t_bgp" -lt 4000
check_within 5 down-rib "Wren RIB: 10.22.2.1/32 withdrawn" route_gone
save down

# --- 3. recovery -------------------------------------------------------------------
in_peer nft delete table inet interop
check_within 40 rec-bfd "recovery: six BFD sessions Up again" bfd_up_wren
check_within 40 rec-bgp "recovery: BGP re-established" bgp_up_wren
check_within 10 rec-rib "recovery: 10.22.2.1/32 back in Wren's RIB" route_in_rib
save recovered

# --- 4. BFD removed ---------------------------------------------------------------
starts() { grep -c 'BGP session established' "$CASE_DIR/wren.log" || true; }
bfd_gone_peer() {
  if [[ "$PEER" == frr ]]; then
    ! vtysh -c 'show bfd peers' | grep -q 'Status: up'
  else
    ! birdc show bfd sessions | grep -qE ' Up '
  fi
}
cp "$CASE_DIR/wren.toml" "$CASE_DIR/with-bfd.toml"
before=$(starts)
sed -i 's/^bfd = true$/bfd = false/' "$CASE_DIR/wren.toml"
kill -HUP "$WREN_PID"
sleep 5
check removed-bfd "remove: Wren has no BFD session left" test "$(up_all)" -eq 0
check removed-peer "remove: the peer's BFD sessions are not Up" bfd_gone_peer
check removed-bgp "remove: BGP stayed Established" bgp_up_wren
check removed-kept "remove: no BGP session started over" test "$(starts)" -eq "$before"
save removed
cp "$CASE_DIR/with-bfd.toml" "$CASE_DIR/wren.toml"
kill -HUP "$WREN_PID"
check_within 40 again-bfd "remove: six BFD sessions Up again" bfd_up_wren
check again-kept "remove: still no BGP session started over" test "$(starts)" -eq "$before"

# --- 5. link flaps -----------------------------------------------------------------
for side in rw rp; do
  held=0
  for i in $(seq "$FLAPS"); do
    in_router ip link set "$side" down
    sleep 2 # well past the detection time: this expiry is the real one
    link_up "$side"
    if wait_until 40 "$side flap $i: BFD Up" bfd_up_wren; then
      before=$(bfd_downs)
      sleep 4
      [[ "$(bfd_downs)" == "$before" ]] && bfd_up_wren && held=$((held + 1))
    fi
  done
  echo "side=$side flaps=$FLAPS held=$held" | tee -a "$CASE_DIR/timing.txt"
  check "flap-$side" "flap: BFD stayed Up after each of $FLAPS flaps of $side ($held)" test "$held" -eq "$FLAPS"
done
check_within 40 flap-bgp "flap: BGP re-established" bgp_up_wren
save flapped
interop_finish

#!/usr/bin/env bash
# Interop case: the peer's routing process dies and comes back — first without,
# then with graceful restart (RFC 4724), with Wren as the receiving speaker.
#
#   Wren  AS 65001  wren0 10.0.0.1/24 2001:db8::1/64   lo 10.11.0.1 2001:db8:11::1
#   peer  AS 65002  peer0 10.0.0.2/24 2001:db8::2/64   lo 10.22.0.1 2001:db8:22::1
#
# A. plain restart (the peer does not advertise graceful restart for any family):
#    1. converged — the peer's loopbacks in Wren's RIB and FIB, pings across;
#    2. the peer's BGP process is SIGKILLed — its TCP connections are closed by its
#       kernel, so Wren must withdraw both routes from RIB and FIB at once;
#    3. the process is started again — both routes relearned, pings across.
# B. graceful restart (FRR: `bgp graceful-restart` + `preserve-fw-state`, restarted
#    with -K; BIRD: `graceful restart on`, restarted with -R):
#    1. the sessions are reset so the capability is renegotiated;
#    2. SIGKILL again — now Wren must keep both routes in RIB and FIB (stale) while
#       the peer is away;
#    3. the peer comes back — sessions re-established, End-of-RIB ends the restart,
#       routes still there and forwarding.
#
# Usage: bash scripts/interop/restart.sh frr|bird
set -euo pipefail
# shellcheck source=scripts/interop/lib.sh
source "$(dirname "$0")/lib.sh"
interop_main restart "$@"
interop_require_peer

cat >"$CASE_DIR/wren.toml" <<EOF
router-id = "10.0.0.1"
[bgp]
enabled             = true
local-as            = 65001
hold-time           = 30
network             = ["10.11.0.1/32", "2001:db8:11::1/128"]
next-hop6           = "2001:db8::1"
ebgp-require-policy = false
[[bgp.neighbor]]
address   = "10.0.0.2"
remote-as = 65002
[[bgp.neighbor]]
address   = "2001:db8::2"
remote-as = 65002
EOF

interop_topology
ip addr add 10.0.0.1/24 dev "$WREN_IF"
ip -6 addr add 2001:db8::1/64 dev "$WREN_IF" nodad
ip addr add 10.11.0.1/32 dev lo
ip -6 addr add 2001:db8:11::1/128 dev lo
in_peer ip addr add 10.0.0.2/24 dev "$PEER_IF"
in_peer ip -6 addr add 2001:db8::2/64 dev "$PEER_IF" nodad
in_peer ip addr add 10.22.0.1/32 dev lo
in_peer ip -6 addr add 2001:db8:22::1/128 dev lo

frr_config() {  # [graceful-restart lines]
  cat >"$CASE_DIR/frr/frr.conf" <<EOF
frr defaults traditional
hostname peer
router bgp 65002
 bgp router-id 10.0.0.2
 no bgp ebgp-requires-policy
 no bgp default ipv4-unicast
 timers bgp 10 30
$*
 neighbor 10.0.0.1 remote-as 65001
 neighbor 10.0.0.1 timers connect 5
 neighbor 2001:db8::1 remote-as 65001
 neighbor 2001:db8::1 timers connect 5
 address-family ipv4 unicast
  network 10.22.0.1/32
  neighbor 10.0.0.1 activate
 exit-address-family
 address-family ipv6 unicast
  network 2001:db8:22::1/128
  neighbor 2001:db8::1 activate
 exit-address-family
EOF
}
bird_config() {  # [graceful-restart option]
  cat >"$CASE_DIR/bird.conf" <<EOF
log "$CASE_DIR/bird.log" all;
router id 10.0.0.2;
protocol device {}
protocol direct { ipv4; ipv6; interface "lo"; }
protocol kernel { ipv4 { export where source = RTS_BGP; }; }
protocol kernel { ipv6 { export where source = RTS_BGP; }; }
protocol bgp wren4 {
  local 10.0.0.2 as 65002;
  neighbor 10.0.0.1 as 65001;
  hold time 30;
  connect retry time 5;
  error wait time 5, 10;
  $*
  ipv4 { import all; export where source = RTS_DEVICE; };
}
protocol bgp wren6 {
  local 2001:db8::2 as 65002;
  neighbor 2001:db8::1 as 65001;
  hold time 30;
  connect retry time 5;
  error wait time 5, 10;
  $*
  ipv6 { import all; export where source = RTS_DEVICE; };
}
EOF
}

if [[ "$PEER" == frr ]]; then
  frr_config
  frr_start bgpd
else
  # BIRD advertises graceful restart awareness by default; switch it off so phase
  # A is a plain restart.
  bird_config "graceful restart off;"
  bird_start
fi

both_established() {
  local o
  o="$(wren_cli show bgp neighbors)"
  grep -q '10.0.0.2 AS 65002 Established' <<<"$o" && grep -q '2001:db8::2 AS 65002 Established' <<<"$o"
}
none_established() { ! wren_cli show bgp neighbors | grep -q 'Established'; }
routes_in_rib() {
  local o
  o="$(wren_cli show bgp)"
  grep -q '10.22.0.1/32 via' <<<"$o" && grep -q '2001:db8:22::1/128 via' <<<"$o"
}
routes_in_fib() {
  ip -4 route show 10.22.0.1 | grep -q 'proto bgp' && ip -6 route show 2001:db8:22::1 | grep -q 'proto bgp'
}
no_routes_in_rib() { ! wren_cli show bgp | grep -Eq '10\.22\.0\.1/32|2001:db8:22::1/128'; }
no_routes_in_fib() {
  ! ip -4 route show 10.22.0.1 | grep -q . && ! ip -6 route show 2001:db8:22::1 | grep -q .
}
forwarding() { ping_from 10.11.0.1 10.22.0.1 && ping_from 2001:db8:11::1 2001:db8:22::1; }

peer_kill() {
  if [[ "$PEER" == frr ]]; then frr_kill bgpd KILL; else bird_kill KILL; fi
}

pcap_start
wren_start

# --- A. plain restart -------------------------------------------------------------
check_within 30 a-est "A: both sessions Established" both_established
check_within 15 a-fib "A: peer loopbacks in Wren's RIB and FIB" routes_in_fib
check routes-rib "A: peer loopbacks in Wren's RIB" routes_in_rib
check_within 10 a-fwd "A: forwarding in both families" forwarding
snapshot a1-converged

peer_kill
check_within 10 a-down "A: Wren noticed the sessions drop" none_established
check_within 5 a-withdrawn-rib "A: routes withdrawn from Wren's RIB" no_routes_in_rib
check_within 5 a-withdrawn-fib "A: routes withdrawn from Wren's FIB" no_routes_in_fib
snapshot a2-peer-dead 2>/dev/null || true

if [[ "$PEER" == frr ]]; then frr_restart bgpd; else bird_start; fi
check_within 40 a-reest "A: sessions re-established after the restart" both_established
check_within 15 a-relearned "A: routes relearned into Wren's FIB" routes_in_fib
check_within 10 a-refwd "A: forwarding again" forwarding
snapshot a3-relearned

# --- B. graceful restart ---------------------------------------------------------
if [[ "$PEER" == frr ]]; then
  frr_config " bgp graceful-restart
 bgp graceful-restart preserve-fw-state
 bgp graceful-restart restart-time 60"
  frr_apply
  vtysh -c "clear bgp *" >"$CASE_DIR/frr/clear.log"
else
  bird_config "graceful restart on;"
  birdc configure >"$CASE_DIR/birdc-configure.log"
  birdc restart wren4 >>"$CASE_DIR/birdc-configure.log"
  birdc restart wren6 >>"$CASE_DIR/birdc-configure.log"
fi
sleep 2
check_within 40 b-est "B: sessions re-established with graceful restart negotiated" both_established
check_within 15 b-fib "B: routes in Wren's FIB" routes_in_fib
if [[ "$PEER" == frr ]]; then
  check b-peer-gr "B: FRR reports graceful restart negotiated with Wren" \
    out_has 'Graceful Restart Capability: advertised and received' vtysh -c "show bgp neighbors 10.0.0.1"
fi
snapshot b1-gr-negotiated

peer_kill
check_within 10 b-down "B: Wren noticed the sessions drop" none_established
sleep 3
check b-retained-rib "B: Wren retains the peer's routes in its RIB while it restarts" routes_in_rib
check b-retained-fib "B: Wren keeps forwarding state (routes still in the FIB)" routes_in_fib
snapshot b2-peer-restarting 2>/dev/null || true

if [[ "$PEER" == frr ]]; then frr_restart bgpd -K; else bird_start -R; fi
check_within 40 b-reest "B: sessions re-established after the graceful restart" both_established
check_within 15 b-eor "B: Wren completed the graceful restart (End-of-RIB)" \
  grep -q 'graceful restart complete' "$CASE_DIR/wren.log"
check_within 10 b-fib-after "B: routes in Wren's FIB after the restart" routes_in_fib
check_within 10 b-fwd "B: forwarding after the restart" forwarding
snapshot b3-recovered
interop_finish

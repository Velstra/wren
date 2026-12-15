#!/usr/bin/env bash
# BGP/MPLS L3VPN (RFC 4364) control-plane smoke test. Two PEs exchange VPN-IPv4
# routes (AFI 1 / SAFI 128) over one iBGP session in the default VRF, each route
# carrying its VRF's Route Distinguisher, Route Targets and label. The receiving PE
# imports each route into the VRFs whose import Route Targets it carries, and into
# no other. Self-contained and rootless.
#
# Runs inside throwaway `unshare -Urn` namespaces (netns-root holds CAP_NET_ADMIN,
# so it can create VRF devices and program the FIB) and never touches the host.
#
# Topology: A (10.0.12.1) <-iBGP AS 65000, vpnv4 = true, default VRF-> B (10.0.12.2)
#
#   A  blue (table 100) rd 65000:1  rt 65000:100  exports static 10.1.1.0/24
#      red  (table 200) rd 65000:2  rt 65000:200  exports static 10.2.2.0/24 (vpn-label 3000)
#      blue also imports 65000:100
#   B  blue  (table 100) rd 65000:3  rt 65000:100  exports static 10.3.3.0/24, imports 65000:100
#      red   (table 200) imports 65000:200, vpn-install = true
#      green (table 300) imports 65000:999 (nothing carries it)
#
# Checked on B:
#   * show bgp vpnv4 lists A's two routes with A's RDs, labels (16 and 3000), the
#     next hop 10.0.12.1 and the importing VRF;
#   * blue imports 10.1.1.0/24, red imports 10.2.2.0/24, green imports nothing;
#   * blue's import is RIB-only — in `show routes` (marked rib-only) but not in
#     kernel table 100 — while red's, with vpn-install, is in kernel table 200;
#   * monitor vpnv4 streams B's own label binding and the imports;
#   * A removing its blue static (SIGHUP reload) withdraws the VPN route, and it
#     leaves B's blue VRF — streamed as a `- vpnv4 import` line;
#   * A going away withdraws everything it advertised from every VRF.
# And on A: blue imports B's 10.3.3.0/24 (both directions work).
#
# SCOPE: the control plane only. The label is advertised and reported but nothing
# pushes or pops it — wren has no MPLS dataplane.
#
# Usage:  bash scripts/bgp-vpnv4-smoke.sh
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=scripts/lib/smoke.sh
source "$REPO/scripts/lib/smoke.sh"
WREN="$REPO/target/debug/wren"

echo "building wren (debug) ..."
(cd "$REPO" && cargo build -p wren-daemon)

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# A's config, with or without the blue static (the reload withdraws it).
a_config() {
  cat <<EOF
router-id = "10.0.12.1"
[[vrf]]
name       = "blue"
table      = 100
rd         = "65000:1"
rt-import  = ["65000:100"]
rt-export  = ["65000:100"]
vpn-export = ["static"]
[[vrf]]
name       = "red"
table      = 200
rd         = "65000:2"
rt-export  = ["rt:65000:200"]
vpn-export = ["static"]
vpn-label  = 3000
EOF
  if [[ $1 == with-blue ]]; then
    cat <<EOF
[[static]]
prefix    = "10.1.1.0/24"
blackhole = true
vrf       = "blue"
EOF
  fi
  cat <<EOF
[[static]]
prefix    = "10.2.2.0/24"
blackhole = true
vrf       = "red"
[bgp]
enabled  = true
local-as = 65000
[[bgp.neighbor]]
address   = "10.0.12.2"
remote-as = 65000
vpnv4     = true
EOF
}
a_config with-blue >"$WORK/a.toml"

cat >"$WORK/b.toml" <<EOF
router-id = "10.0.12.2"
[[vrf]]
name       = "blue"
table      = 100
rd         = "65000:3"
rt-import  = ["65000:100"]
rt-export  = ["65000:100"]
vpn-export = ["static"]
[[vrf]]
name        = "red"
table       = 200
rt-import   = ["65000:200"]
vpn-install = true
[[vrf]]
name      = "green"
table     = 300
rt-import = ["65000:999"]
[[static]]
prefix    = "10.3.3.0/24"
blackhole = true
vrf       = "blue"
[bgp]
enabled  = true
local-as = 65000
[[bgp.neighbor]]
address   = "10.0.12.1"
remote-as = 65000
vpnv4     = true
passive   = true
EOF

export WREN WORK
a_config without-blue >"$WORK/a-reload.toml"

smoke_ns --timeout 120 bash -c '
  set -e
  ip link set lo up
  setsid unshare -n -- sleep 110 & B=$!
  sleep 0.3
  # The core link, in the default VRF on both sides.
  ip link add veth0 type veth peer name veth1
  ip link set veth1 netns $B
  ip addr add 10.0.12.1/24 dev veth0; ip link set veth0 up
  nsenter -t $B -n ip link set lo up
  nsenter -t $B -n ip addr add 10.0.12.2/24 dev veth1
  nsenter -t $B -n ip link set veth1 up
  # The VRF devices (no member interfaces: the customer side is out of scope).
  for v in "blue 100" "red 200"; do set -- $v; ip link add $1 type vrf table $2; ip link set $1 up; done
  for v in "blue 100" "red 200" "green 300"; do
    set -- $v
    nsenter -t $B -n ip link add $1 type vrf table $2
    nsenter -t $B -n ip link set $1 up
  done

  nsenter -t $B -n "$WREN" --config "$WORK/b.toml" --backend kernel --socket "$WORK/b.sock" >"$WORK/b.log" 2>&1 &
  BW=$!
  "$WREN" --config "$WORK/a.toml" --backend kernel --socket "$WORK/a.sock" >"$WORK/a.log" 2>&1 &
  AW=$!
  bsh() { nsenter -t $B -n "$WREN" --socket "$WORK/b.sock" "$@"; }

  learned=0
  for _ in $(seq 1 60); do  # up to ~30s
    if bsh show bgp vpnv4 2>/dev/null | grep -q "10.2.2.0/24" \
       && bsh show bgp vpnv4 2>/dev/null | grep -q "10.1.1.0/24" \
       && "$WREN" --socket "$WORK/a.sock" show bgp vpnv4 vrf 2>/dev/null | grep -q "10.3.3.0/24"; then
      learned=1; break
    fi
    sleep 0.5
  done
  sleep 1

  echo "=== B: show bgp vpnv4 ==="; bsh show bgp vpnv4 | tee "$WORK/b-vpnv4.out"
  echo "=== B: show bgp vpnv4 vrf ==="; bsh show bgp vpnv4 vrf | tee "$WORK/b-vrfs.out"
  echo "=== B: show routes ==="; bsh show routes | tee "$WORK/b-routes.out"
  echo "=== B: ip route show table 100 ==="; nsenter -t $B -n ip route show table 100 | tee "$WORK/b-t100.out"
  echo "=== B: ip route show table 200 ==="; nsenter -t $B -n ip route show table 200 | tee "$WORK/b-t200.out"
  echo "=== B: ip route show table 300 ==="; nsenter -t $B -n ip route show table 300 | tee "$WORK/b-t300.out"
  echo "=== A: show bgp vpnv4 vrf ==="; "$WREN" --socket "$WORK/a.sock" show bgp vpnv4 vrf | tee "$WORK/a-vrfs.out"

  # The monitor feed: snapshot, then the live withdrawal caused by A dropping its
  # blue static on a SIGHUP reload.
  timeout 8 nsenter -t $B -n "$WREN" --socket "$WORK/b.sock" monitor vpnv4 >"$WORK/b-monitor.out" 2>&1 &
  MON=$!
  sleep 1
  cp "$WORK/a-reload.toml" "$WORK/a.toml"
  kill -HUP $AW
  for _ in $(seq 1 30); do
    if ! bsh show bgp vpnv4 | grep -q "10.1.1.0/24"; then break; fi
    sleep 0.5
  done
  sleep 1
  echo "=== B: show bgp vpnv4 vrf (after A withdrew blue 10.1.1.0/24) ==="; bsh show bgp vpnv4 vrf | tee "$WORK/b-vrfs-reload.out"
  wait $MON 2>/dev/null || true
  echo "=== B: monitor vpnv4 ==="; cat "$WORK/b-monitor.out"

  # A goes away: B must drop what A taught it from every VRF.
  kill $AW 2>/dev/null || true
  wait $AW 2>/dev/null || true
  for _ in $(seq 1 30); do
    if ! bsh show bgp vpnv4 | grep -q "10.2.2.0/24"; then break; fi
    sleep 0.5
  done
  echo "=== B: show bgp vpnv4 vrf (after A stopped) ==="; bsh show bgp vpnv4 vrf | tee "$WORK/b-vrfs-down.out"
  echo "=== B: ip route show table 200 (after A stopped) ==="; nsenter -t $B -n ip route show table 200 | tee "$WORK/b-t200-down.out"

  echo "learned=$learned" >"$WORK/result.txt"
  if [[ $learned -ne 1 ]]; then echo "--- A ---"; cat "$WORK/a.log"; echo "--- B ---"; cat "$WORK/b.log"; fi
  kill $BW 2>/dev/null || true
  wait $BW 2>/dev/null || true
  kill $B 2>/dev/null || true
'

echo "=== checks ==="
ok=1
check() { if eval "$2"; then echo "OK: $1"; else echo "FAIL: $1"; ok=0; fi; }

check "the PEs exchanged VPNv4 routes"                   "grep -q 'learned=1' '$WORK/result.txt'"
check "B holds blue's route with A's RD, label and nh"   "grep -q 'rd 65000:1 prefix 10.1.1.0/24 label 16 nh 10.0.12.1 from 10.0.12.1 rt 65000:100 vrf blue' '$WORK/b-vpnv4.out'"
check "B holds red's route with the explicit label"      "grep -q 'rd 65000:2 prefix 10.2.2.0/24 label 3000 nh 10.0.12.1 from 10.0.12.1 rt 65000:200 vrf red' '$WORK/b-vpnv4.out'"
check "B lists its own export as local"                  "grep -q 'rd 65000:3 prefix 10.3.3.0/24 label 16 local vrf blue rt 65000:100' '$WORK/b-vpnv4.out'"
check "blue imports 10.1.1.0/24, not installed"          "grep -q '  10.1.1.0/24 rd 65000:1 label 16 nh 10.0.12.1 rt 65000:100 installed no' '$WORK/b-vrfs.out'"
check "red imports 10.2.2.0/24, installed"               "grep -q '  10.2.2.0/24 rd 65000:2 label 3000 nh 10.0.12.1 rt 65000:200 installed yes' '$WORK/b-vrfs.out'"
check "green imports nothing"                            "awk '/^vrf green/{g=1;next} /^vrf /{g=0} g' '$WORK/b-vrfs.out' | (! grep -q .)"
check "blue does not import red's route, nor red blue's" "! awk '/^vrf blue/{g=1;next} /^vrf /{g=0} g' '$WORK/b-vrfs.out' | grep -q 10.2.2.0 && ! awk '/^vrf red/{g=1;next} /^vrf /{g=0} g' '$WORK/b-vrfs.out' | grep -q 10.1.1.0"
check "show routes has blue's import as rib-only"        "grep -Eq '^10.1.1.0/24 via 10.0.12.1 table 100 proto bgp metric 0 rib-only' '$WORK/b-routes.out'"
check "the rib-only import is not in kernel table 100"   "! grep -q '10.1.1.0/24' '$WORK/b-t100.out'"
check "the vpn-install import is in kernel table 200"    "grep -q '10.2.2.0/24 via 10.0.12.1' '$WORK/b-t200.out'"
check "nothing landed in green's table 300"              "! grep -q '10\\.' '$WORK/b-t300.out'"
check "A imported B's blue route (both directions)"      "grep -q '  10.3.3.0/24 rd 65000:3 label 16 nh 10.0.12.2 rt 65000:100 installed no' '$WORK/a-vrfs.out'"
check "monitor: B's own label binding"                   "grep -q '^+ vpnv4 local vrf blue table 100 rd 65000:3 label 16$' '$WORK/b-monitor.out'"
check "monitor: blue's import"                           "grep -q '^+ vpnv4 import vrf blue table 100 prefix 10.1.1.0/24 rd 65000:1 label 16 nh 10.0.12.1 rt 65000:100 install no$' '$WORK/b-monitor.out'"
check "monitor: red's import"                            "grep -q '^+ vpnv4 import vrf red table 200 prefix 10.2.2.0/24 rd 65000:2 label 3000 nh 10.0.12.1 rt 65000:200 install yes$' '$WORK/b-monitor.out'"
check "monitor: snapshot terminated"                     "grep -q '^% end-of-dump$' '$WORK/b-monitor.out'"
check "monitor: the withdrawal streamed live"            "grep -q '^- vpnv4 import vrf blue table 100 prefix 10.1.1.0/24$' '$WORK/b-monitor.out'"
check "A's withdrawal left blue, red kept its route"     "! grep -q '10.1.1.0/24' '$WORK/b-vrfs-reload.out' && grep -q '  10.2.2.0/24 rd 65000:2' '$WORK/b-vrfs-reload.out'"
check "A down: red's import is gone from every view"     "! grep -q '10.2.2.0/24' '$WORK/b-vrfs-down.out' && ! grep -q '10.2.2.0/24' '$WORK/b-t200-down.out'"

[[ $ok -eq 1 ]] && echo "BGP VPNv4 (L3VPN control plane) smoke test: OK"
exit $(( ok == 1 ? 0 : 1 ))

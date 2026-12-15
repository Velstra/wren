#!/usr/bin/env bash
# EVPN multihoming (RFC 7432 §8, RFC 8365 §8) control-plane smoke test. Two PEs
# share one Ethernet Segment, a third PE is remote, and a route reflector relays
# EVPN between them. Self-contained and rootless.
#
# Runs inside throwaway `unshare -Urn` namespaces and never touches the host.
#
# Topology — AS 65010 on one L2 segment (a bridge in the RR namespace):
#
#                  RR (10.0.0.254)  — reflects EVPN, no VTEP
#                   |  bridge br0 (10.0.0.0/24)
#        +----------+-----------+
#   PE1 (10.0.0.1)  PE2 (10.0.0.2)  PE3 (10.0.0.3)
#     \______ ES server-a ______/     remote, single-homed
#
# Every PE has EVI 100 / VNI 10100 and EVI 101 / VNI 10101. PE1 and PE2 are both
# attached to segment server-a (ESI 03:02:00:5e:00:00:01:00:00:01, All-Active,
# both VNIs, interface bond0); PE3 is attached to nothing.
#
# Checked:
#   * PE1 and PE2 each import the other's Ethernet Segment route and elect the same
#     DF per VNI by the modulus rule: 10100 (even) -> 10.0.0.1, 10101 -> 10.0.0.2.
#     `show bgp evpn es` and the `monitor evpn` snapshot agree on both PEs, with
#     opposite roles.
#   * PE3 receives the type-1 and type-4 routes (`show bgp evpn`), but has no
#     local segment, so it imports no Ethernet Segment route (no peer, no DF).
#   * PE1 advertises a MAC learned on bond0 (`evpn advertise … interface bond0`);
#     PE2 never learns it. PE3 resolves it to both PEs (aliasing): the alias set
#     10.0.0.1,10.0.0.2 in `show bgp evpn es` and `monitor evpn`, the MAC bound to
#     the ESI (`mac-es`), still forwarded to PE1.
#   * PE1 stops. PE3's live monitor shows the mass withdrawal — PE1 leaves the
#     segment (`- evpn ad`), the alias set shrinks to PE2, and the MAC is
#     re-pointed to PE2 before its own withdrawal arrives. PE2 becomes DF for both
#     VNIs and loses its segment peer; on PE2, where the segment is now unreachable
#     from remote PEs, the MAC is withdrawn exactly once.
#
# SCOPE: the control plane. Nothing here blocks BUM traffic on a non-DF or filters
# it from segment peers; that is the forwarding plane's job.
#
# Usage:  bash scripts/bgp-evpn-multihoming-smoke.sh
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=scripts/lib/smoke.sh
source "$REPO/scripts/lib/smoke.sh"
WREN="$REPO/target/debug/wren"

if [[ ! -x "$WREN" ]]; then
  echo "building wren (debug) ..."
  (cd "$REPO" && cargo build -p wren-daemon)
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

ESI="03:02:00:5e:00:00:01:00:00:01"
MAC="02:00:5e:00:01:01"

cat >"$WORK/rr.toml" <<EOF
router-id = "10.0.0.254"
[bgp]
enabled  = true
local-as = 65010
EOF
for pe in 1 2 3; do
  cat >>"$WORK/rr.toml" <<EOF
[[bgp.neighbor]]
address                = "10.0.0.$pe"
remote-as              = 65010
route-reflector-client = true
evpn                   = true
EOF
done

# pe_config <n> <on-segment: yes|no>
pe_config() {
  cat <<EOF
router-id = "10.0.0.$1"
[bgp]
enabled  = true
local-as = 65010
[[bgp.neighbor]]
address   = "10.0.0.254"
remote-as = 65010
passive   = true
evpn      = true
[bgp.evpn]
vtep-ip = "10.0.0.$1"
[[bgp.evpn.instance]]
evi = 100
vni = 10100
[[bgp.evpn.instance]]
evi = 101
vni = 10101
EOF
  if [[ "$2" == yes ]]; then
    cat <<EOF
[[bgp.evpn.segment]]
name       = "server-a"
esi        = "$ESI"
mode       = "all-active"
vnis       = [10100, 10101]
interfaces = ["bond0"]
EOF
  fi
}
pe_config 1 yes >"$WORK/pe1.toml"
pe_config 2 yes >"$WORK/pe2.toml"
pe_config 3 no >"$WORK/pe3.toml"

for f in pe1 pe2 pe3 rr; do
  "$WREN" check --config "$WORK/$f.toml" >/dev/null
done

export WREN WORK MAC
smoke_ns --timeout 120 bash -c '
  set -e
  ip link set lo up
  ip link add br0 type bridge
  ip addr add 10.0.0.254/24 dev br0
  ip link set br0 up
  HOLD=()
  for pe in 1 2 3; do
    setsid unshare -n -- sleep 110 &
    HOLD[pe]=$!
  done
  sleep 0.3
  for pe in 1 2 3; do
    ns=${HOLD[pe]}
    ip link add "veth_b$pe" type veth peer name "veth_p$pe"
    ip link set "veth_p$pe" netns "$ns"
    ip link set "veth_b$pe" master br0
    ip link set "veth_b$pe" up
    nsenter -t "$ns" -n ip link set lo up
    nsenter -t "$ns" -n ip addr add "10.0.0.$pe/24" dev "veth_p$pe"
    nsenter -t "$ns" -n ip link set "veth_p$pe" up
  done

  "$WREN" --config "$WORK/rr.toml" --backend kernel --socket "$WORK/rr.sock" >"$WORK/rr.log" 2>&1 &
  RRW=$!
  W=()
  for pe in 1 2 3; do
    nsenter -t "${HOLD[pe]}" -n "$WREN" --config "$WORK/pe$pe.toml" --backend kernel \
      --socket "$WORK/pe$pe.sock" >"$WORK/pe$pe.log" 2>&1 &
    W[pe]=$!
  done
  pe() { local n=$1; shift; nsenter -t "${HOLD[n]}" -n "$WREN" --socket "$WORK/pe$n.sock" "$@"; }
  cleanup() {
    kill "${W[@]}" "$RRW" 2>/dev/null || true
    wait "${W[@]}" "$RRW" 2>/dev/null || true
    kill "${HOLD[@]}" 2>/dev/null || true
  }
  trap cleanup EXIT

  # Wait for the segment to form: each PE sees the other as a segment peer.
  formed=0
  for _ in $(seq 1 60); do  # up to ~30s
    if pe 1 show bgp evpn es 2>/dev/null | grep -q "peer 10.0.0.2" \
       && pe 2 show bgp evpn es 2>/dev/null | grep -q "peer 10.0.0.1" \
       && pe 3 show bgp evpn es 2>/dev/null | grep -q "alias vni 10100 -> 10.0.0.1,10.0.0.2"; then
      formed=1; break
    fi
    sleep 0.5
  done

  # PE1 learns a MAC on the segment interface; PE2 never does.
  pe 1 evpn advertise 10100 "$MAC" 10.100.0.11 interface bond0 | tee "$WORK/advertise.out"
  for _ in $(seq 1 30); do
    if pe 3 show evpn 2>/dev/null | grep -q "$MAC"; then break; fi
    sleep 0.5
  done
  sleep 1

  for n in 1 2 3; do
    echo "=== PE$n: show bgp evpn es ==="; pe "$n" show bgp evpn es | tee "$WORK/pe$n-es.out"
  done
  echo "=== PE3: show bgp evpn ==="; pe 3 show bgp evpn | tee "$WORK/pe3-bgp-evpn.out"
  echo "=== PE3: show evpn ==="; pe 3 show evpn | tee "$WORK/pe3-evpn.out"
  for n in 1 2 3; do
    echo "=== PE$n: monitor evpn (snapshot) ==="
    timeout 2 nsenter -t "${HOLD[n]}" -n "$WREN" --socket "$WORK/pe$n.sock" monitor evpn \
      >"$WORK/pe$n-snapshot.out" 2>&1 || true
    cat "$WORK/pe$n-snapshot.out"
  done

  # Live: PE1 goes away while PE2 and PE3 watch.
  for n in 2 3; do
    timeout 10 nsenter -t "${HOLD[n]}" -n "$WREN" --socket "$WORK/pe$n.sock" monitor evpn \
      >"$WORK/pe$n-live.out" 2>&1 &
    MON[n]=$!
  done
  sleep 1
  kill "${W[1]}"
  wait "${W[1]}" 2>/dev/null || true
  for _ in $(seq 1 30); do
    if ! pe 3 show evpn | grep -q "$MAC"; then break; fi
    sleep 0.5
  done
  sleep 1
  echo "=== PE2: show bgp evpn es (after PE1 stopped) ==="; pe 2 show bgp evpn es | tee "$WORK/pe2-es-after.out"
  echo "=== PE3: show bgp evpn es (after PE1 stopped) ==="; pe 3 show bgp evpn es | tee "$WORK/pe3-es-after.out"
  wait "${MON[2]}" "${MON[3]}" 2>/dev/null || true
  for n in 2 3; do echo "=== PE$n: monitor evpn (live) ==="; cat "$WORK/pe$n-live.out"; done

  echo "formed=$formed" >"$WORK/result.txt"
  if [[ $formed -ne 1 ]]; then
    for f in rr pe1 pe2 pe3; do echo "--- $f log ---"; cat "$WORK/$f.log"; done
  fi
'

echo "=== checks ==="
ok=1
check() { if eval "$2"; then echo "OK: $1"; else echo "FAIL: $1"; ok=0; fi; }
has() { grep -qF -- "$2" "$WORK/$1"; }

check "the segment formed (peers on PE1/PE2, alias on PE3)" "grep -q 'formed=1' '$WORK/result.txt'"
check "the advertised MAC carries the segment's ESI"         "has advertise.out 'mac $MAC esi $ESI'"
# DF election, the same result from both sides.
check "PE1 shows PE2 as a segment peer"                      "has pe1-es.out '  peer 10.0.0.2 df-election modulus'"
check "PE2 shows PE1 as a segment peer"                      "has pe2-es.out '  peer 10.0.0.1 df-election modulus'"
check "PE1: DF vni 10100 is itself"                          "has pe1-es.out '  df vni 10100 10.0.0.1 (this router) modulus'"
check "PE1: DF vni 10101 is PE2"                             "has pe1-es.out '  df vni 10101 10.0.0.2 modulus'"
check "PE2: DF vni 10100 is PE1"                             "has pe2-es.out '  df vni 10100 10.0.0.1 modulus'"
check "PE2: DF vni 10101 is itself"                          "has pe2-es.out '  df vni 10101 10.0.0.2 (this router) modulus'"
check "PE1 streams its segment, peer and roles" \
  "has pe1-snapshot.out '+ evpn es $ESI local name server-a mode all-active vnis 10100,10101 interfaces bond0' \
   && has pe1-snapshot.out '+ evpn es $ESI peer 10.0.0.2' \
   && has pe1-snapshot.out '+ evpn df $ESI vni 10100 pe 10.0.0.1 role df' \
   && has pe1-snapshot.out '+ evpn df $ESI vni 10101 pe 10.0.0.2 role non-df'"
check "PE2 streams the same DFs with opposite roles" \
  "has pe2-snapshot.out '+ evpn df $ESI vni 10100 pe 10.0.0.1 role non-df' \
   && has pe2-snapshot.out '+ evpn df $ESI vni 10101 pe 10.0.0.2 role df'"
# The remote PE.
check "PE3 receives both PEs' type-1 and type-4 routes" \
  "grep -q '^\[4\]:10.0.0.1:0:$ESI:10.0.0.1 ' '$WORK/pe3-bgp-evpn.out' \
   && grep -q '^\[4\]:10.0.0.2:0:$ESI:10.0.0.2 ' '$WORK/pe3-bgp-evpn.out' \
   && grep -q '^\[1\]:10.0.0.1:0:$ESI:max-et label 0 ' '$WORK/pe3-bgp-evpn.out' \
   && grep -q '^\[1\]:10.0.0.2:100:$ESI:0 label 10100 ' '$WORK/pe3-bgp-evpn.out'"
check "PE3 imports no Ethernet Segment route (no local segment)" \
  "has pe3-es.out 'ES $ESI remote' && ! grep -Eq 'peer|df vni|local' '$WORK/pe3-es.out'"
check "PE3: both PEs reach the segment"                      "has pe3-es.out '  ad 10.0.0.1 all-active label 0' && has pe3-es.out '  ad 10.0.0.2 all-active label 0'"
check "PE3: alias set is PE1 and PE2 in both VNIs" \
  "has pe3-es.out '  alias vni 10100 -> 10.0.0.1,10.0.0.2 all-active' && has pe3-es.out '  alias vni 10101 -> 10.0.0.1,10.0.0.2 all-active'"
check "PE3: the MAC goes to PE1 and names the segment"      "has pe3-evpn.out 'mac $MAC -> vtep 10.0.0.1 ip 10.100.0.11 esi $ESI'"
check "PE3 streams the MAC unchanged, its ESI and the alias set" \
  "has pe3-snapshot.out '+ evpn vni 10100 mac $MAC ip 10.100.0.11 vtep 10.0.0.1' \
   && has pe3-snapshot.out '+ evpn mac-es vni 10100 mac $MAC esi $ESI' \
   && has pe3-snapshot.out '+ evpn alias $ESI vni 10100 vteps 10.0.0.1,10.0.0.2 mode all-active'"
# Mass withdrawal, live.
check "PE3 live: PE1 leaves the segment"                     "has pe3-live.out '- evpn ad $ESI pe 10.0.0.1'"
check "PE3 live: the alias set shrinks to PE2"               "has pe3-live.out '+ evpn alias $ESI vni 10100 vteps 10.0.0.2 mode all-active'"
check "PE3 live: the MAC is re-pointed to PE2 before it is withdrawn" \
  "awk -v m='$MAC' '\$0 == \"+ evpn vni 10100 mac \" m \" ip 10.100.0.11 vtep 10.0.0.2\" {r=NR} \$0 == \"- evpn vni 10100 mac \" m {w=NR} END {exit !(r && w && r < w)}' '$WORK/pe3-live.out'"
check "PE2 live: PE1 leaves, PE2 is DF for both VNIs" \
  "has pe2-live.out '- evpn es $ESI peer 10.0.0.1' && has pe2-live.out '+ evpn df $ESI vni 10100 pe 10.0.0.2 role df'"
check "PE2 live: the MAC is withdrawn exactly once" \
  "[[ \$(grep -cxF -- '- evpn vni 10100 mac $MAC' '$WORK/pe2-live.out') -eq 1 ]]"
check "PE2 afterwards: no peer, DF for everything" \
  "! grep -q 'peer' '$WORK/pe2-es-after.out' && has pe2-es-after.out '  df vni 10100 10.0.0.2 (this router) modulus' && has pe2-es-after.out '  df vni 10101 10.0.0.2 (this router) modulus'"
check "PE3 afterwards: only PE2 reaches the segment" \
  "has pe3-es-after.out '  ad 10.0.0.2 all-active label 0' && ! grep -q 'ad 10.0.0.1' '$WORK/pe3-es-after.out'"

if [[ $ok -ne 1 ]]; then
  for f in rr pe1 pe2 pe3; do echo "--- $f log (tail) ---"; tail -20 "$WORK/$f.log"; done
  echo "bgp evpn multihoming smoke test: FAILED"
  exit 1
fi
echo "bgp evpn multihoming smoke test: OK"

#!/usr/bin/env bash
# VRRP on a busy host smoke test — the master stays master while thousands of addresses
# come and go on another interface. Self-contained, rootless: runs inside throwaway
# namespaces (`smoke_ns`) and never touches the host.
#
# Routers A (priority 200) and B run VRRP on a link, with an advertisement every 100 ms. B
# takes over after 360 ms without one. On A 4000 addresses are added to and removed from a
# dummy interface without a pause for 15 s.
#
# Checks: B takes over at most TOLERATED times. Before the fix it did so about 20 times. An
# overloaded machine may hold A up for once.
#
# Usage:  bash scripts/vrrp-busy-smoke.sh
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
export WREN WORK

smoke_ns --timeout 60 bash -euo pipefail <<'TEST'
TOLERATED=2
ip link set lo up
unshare -n -- sleep 100 & BPID=$!
smoke_wait_netns "$BPID"
in_b() { nsenter -t "$BPID" -n "$@"; }
in_b ip link set lo up
ip link add v1 type veth peer name v2 netns "$BPID"
ip addr add 10.0.0.1/24 dev v1; ip link set v1 up
in_b ip addr add 10.0.0.2/24 dev v2; in_b ip link set v2 up
ip link add busy0 type dummy; ip link set busy0 up

for n in 1 2; do
  cat >"$WORK/$n.toml" <<EOF
router-id = "10.0.0.$n"
[[vrrp]]
interface = "v$n"
vrid = 5
priority = $((300 - n * 100))
advert-interval = 100
virtual-address = ["10.0.0.100"]
prefix-length = 24
EOF
done
export NO_COLOR=1 RUST_LOG=info
"$WREN" -c "$WORK/1.toml" --backend kernel --socket "$WORK/1.sock" >"$WORK/1.log" 2>&1 &
in_b "$WREN" -c "$WORK/2.toml" --backend kernel --socket "$WORK/2.sock" >"$WORK/2.log" 2>&1 &
holds() { ip -o addr show dev v1 | grep -q "10.0.0.100/24"; }
for _ in $(seq 100); do if holds; then break; fi; sleep 0.1; done
holds || { echo "FAIL: A did not become master"; cat "$WORK/1.log"; exit 1; }
sleep 2

for action in add del; do
  for i in $(seq 0 3999); do echo "addr $action 172.16.$((i / 250)).$((i % 250 + 1))/32 dev busy0"; done >"$WORK/$action"
done
takeovers() { grep -c "becoming MASTER" "$WORK/2.log" || true; }
before=$(takeovers)
rounds=0
end=$((SECONDS + 15))
while ((SECONDS < end)); do
  ip -batch "$WORK/add"
  ip -batch "$WORK/del"
  rounds=$((rounds + 1))
done
count=$(($(takeovers) - before))
echo "$rounds rounds of 4000 addresses, B took over $count times"
if ((rounds < 3)); then echo "FAIL: too few changes to tell anything"; exit 1; fi
if ((count > TOLERATED)); then echo "FAIL: the backup took over while the master was up"; exit 1; fi
sleep 1
holds || { echo "FAIL: A does not hold the address"; tail -n 20 "$WORK/1.log"; exit 1; }
TEST
echo "VRRP on a busy host smoke test: OK"

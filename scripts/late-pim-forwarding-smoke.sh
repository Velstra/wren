#!/usr/bin/env bash
# PIM forwarding smoke test — what the kernel forwards follows the interfaces. The kernel
# knows them by a number, which the next interface gets when one is deleted. Self-contained,
# rootless: runs inside throwaway namespaces (`smoke_ns`) and never touches the host.
#
# Router A forwards two groups from src0 to keep0, which has a member, and to late0, where
# router B joins them for the member behind it.
#
# Checks, in the kernel's forwarding table:
#   * both groups go to keep0 and late0;
#   * late0 is deleted and next0, where nobody wants them, gets its number: they go to
#     keep0 only;
#   * late0 is created again and B joins again: they go there as well.
#
# Usage:  bash scripts/late-pim-forwarding-smoke.sh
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

{
  printf 'router-id = "10.0.1.1"\n[multicast]\nenabled = true\n'
  for i in src0 keep0 late0 next0; do printf '[[multicast.interface]]\nname = "%s"\n' "$i"; done
  printf '[multicast.pim]\nenabled = true\nrp-address = "10.0.1.1"\n'
  printf 'interface = ["src0", "keep0", "late0", "next0"]\n'
} >"$WORK/a.toml"
cat >"$WORK/b.toml" <<'TOML'
router-id = "10.0.3.2"
[multicast]
enabled = true
[[multicast.interface]]
name = "lan0"
[multicast.pim]
enabled = true
rp-address = "10.0.1.1"
interface = ["late0p", "lan0"]
TOML

cat >"$WORK/inner.sh" <<'INNER'
set -euo pipefail
LIMIT=15
bad=0
pass() { echo "OK: $*"; }
fail() { echo "FAIL: $*"; bad=1; }
number() { awk -v i="$1" '$2 == i {print $1}' /proc/net/ip_mr_vif; }
# goes_to GROUP INTERFACE... — are these the outgoing interfaces of the group?
goes_to() {
  local group=$1 want have
  shift
  want=$(for i in "$@"; do number "$i"; done | sort -n | xargs)
  # Group Origin Iif Pkts Bytes Wrong Oifs, those as number:ttl.
  have=$(awk -v g="$group" '$1 == g {for (i = 7; i <= NF; i++) {split($i, o, ":"); print o[1]}}' \
    /proc/net/ip_mr_cache | sort -n | xargs)
  [[ $(wc -w <<<"$want") == "$#" && $have == "$want" ]]
}
both() { goes_to 010101EF "$@" && goes_to 020202EF "$@"; } # 239.1.1.1, 239.2.2.2
await() { # await WHAT COMMAND...
  local what=$1 t0
  shift
  t0=$(smoke_now_ms)
  while (($(smoke_now_ms) - t0 < LIMIT * 1000)); do
    if "$@"; then pass "$what after $(($(smoke_now_ms) - t0)) ms"; return; fi
    sleep 0.1
  done
  fail "$what: not within $LIMIT s"
  cat /proc/net/ip_mr_vif /proc/net/ip_mr_cache
}
lan() { # lan INTERFACE SUBNET NAMESPACE — a link to a host there
  ip link add "$1" type veth peer name "$1p"
  ip link set "$1p" netns "$3"
  ip addr add "10.0.$2.1/24" dev "$1"; ip link set "$1" up
  nsenter -t "$3" -n ip addr add "10.0.$2.2/24" dev "$1p"
  nsenter -t "$3" -n ip link set "$1p" up
}
member() { # member INTERFACE NAMESPACE — joins both groups there
  for g in 239.1.1.1 239.2.2.2; do
    nsenter -t "$2" -n "$WREN" mcast-join "$g" --iface "$1p" >/dev/null 2>&1 &
  done
}

ip link set lo up
declare -A ns
for n in src keep b behind next; do
  unshare -n -- sleep 300 & ns[$n]=$!
done
sleep 0.5
lan src0 1 "${ns[src]}"
lan keep0 2 "${ns[keep]}"
nsenter -t "${ns[src]}" -n ip route add 224.0.0.0/4 dev src0p
export NO_COLOR=1 RUST_LOG=${RUST_LOG:-info,wren::pim=debug}
"$WREN" -c "$WORK/a.toml" --socket "$WORK/a.sock" >"$WORK/a.log" 2>&1 &
to_b() { # the link to B, and B's way to the RP
  lan late0 3 "${ns[b]}"
  nsenter -t "${ns[b]}" -n ip route add 10.0.1.0/24 via 10.0.3.1
}
nsenter -t "${ns[b]}" -n ip link add lan0 type veth peer name lan0p netns "${ns[behind]}"
nsenter -t "${ns[b]}" -n ip addr add 10.0.5.1/24 dev lan0
nsenter -t "${ns[b]}" -n ip link set lan0 up
nsenter -t "${ns[behind]}" -n ip addr add 10.0.5.2/24 dev lan0p
nsenter -t "${ns[behind]}" -n ip link set lan0p up
to_b
nsenter -t "${ns[b]}" -n "$WREN" -c "$WORK/b.toml" --socket "$WORK/b.sock" >"$WORK/b.log" 2>&1 &
member keep0 "${ns[keep]}"; member lan0 "${ns[behind]}"
nsenter -t "${ns[src]}" -n bash -c '
  while sleep 0.2; do
    for g in 239.1.1.1 239.2.2.2; do echo x >"/dev/udp/$g/5000"; done
  done' 2>/dev/null &

await "both groups go to keep0 and late0" both keep0 late0
old=$(number late0)

ip link del late0
lan next0 4 "${ns[next]}"
await "next0 has the number of late0" eval '[[ $(number next0) == '"$old"' ]]'
sleep 1.5
if both keep0; then pass "they go to keep0 only"
else fail "the groups go elsewhere"; cat /proc/net/ip_mr_vif /proc/net/ip_mr_cache; fi

to_b
await "they go to late0 again" both keep0 late0
if ((bad)); then tail -n 60 "$WORK/a.log"; echo "--- B"; tail -n 30 "$WORK/b.log"; fi
exit "$bad"
INNER

export WREN WORK
smoke_ns --timeout 120 bash "$WORK/inner.sh" || { echo "PIM forwarding smoke test: FAIL"; exit 1; }
echo "PIM forwarding smoke test: OK"

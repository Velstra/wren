#!/usr/bin/env bash
# Run the privileged Netlink acceptance tests in a disposable user/network
# namespace. Build first so dependency downloads do not need namespace routing.
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=scripts/lib/smoke.sh
source scripts/lib/smoke.sh
cargo test -p wren-netlink --locked --no-run

smoke_ns bash -euo pipefail -c '
  ip link set lo up
  ip link add d0 type dummy
  ip address add 192.168.1.1/24 dev d0
  ip address add 2001:db8::1/64 dev d0
  ip link set d0 up
  ip link add d1 type dummy
  ip address add 192.168.2.1/24 dev d1
  ip address add 2001:db8:2::1/64 dev d1
  ip link set d1 up
  # Gateway validation needs usable addresses, not ones still undergoing DAD.
  for attempt in $(seq 1 50); do
    if ! ip -6 address show tentative | grep -q tentative; then break; fi
    sleep 0.1
  done
  test -z "$(ip -6 address show tentative)"
  # One at a time: the tests share the interfaces and the routing table.
  cargo test -p wren-netlink --locked --offline -- --ignored --nocapture --test-threads=1
'

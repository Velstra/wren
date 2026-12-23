# shellcheck shell=bash
# Shared helpers for the rootless smoke tests (`scripts/*-smoke.sh`) and their
# runner. Source it, do not run it:
#
#   REPO="$(cd "$(dirname "$0")/.." && pwd)"
#   # shellcheck source=scripts/lib/smoke.sh
#   source "$REPO/scripts/lib/smoke.sh"

# smoke_ns [--timeout SECONDS] COMMAND [ARG...]
#
# Run COMMAND as root of fresh user, network, mount and PID namespaces. This is
# what every smoke runs its topology in, in place of a bare `unshare -Urn`.
#
# COMMAND is PID 1 of the new PID namespace, and when PID 1 exits the kernel
# kills every other process in the namespace: the wren daemons, the `sleep`
# holders of the peer network namespaces, helpers, captures. Nothing a smoke
# starts inside can outlive it, on any exit path — a failed `set -e` line, a
# timeout, an early `exit` — without each smoke having to track and kill PIDs.
# `--kill-child` covers the outer side: if `unshare` itself is killed, PID 1
# gets SIGKILL and takes the namespace with it.
#
# `--mount-proc` gives the namespace its own /proc, so a `$!` taken inside is
# the PID that `nsenter -t` and `ip link set ... netns` resolve.
#
# With `--timeout`, the namespace is ended after SECONDS. `unshare --fork`
# blocks SIGTERM while it waits for its child, and PID 1 ignores signals it has
# no handler for, so a plain `timeout` would leave a hung smoke hanging; the
# SIGKILL from `--kill-after` is what ends it.
smoke_ns() {
  local ns=(unshare -Urnm --pid --fork --kill-child --mount-proc)
  if [[ "${1:-}" == --timeout ]]; then
    local limit="$2"
    shift 2
    timeout --kill-after=5 "$limit" "${ns[@]}" "$@"
  else
    "${ns[@]}" "$@"
  fi
}

# smoke_wait_netns PID...
#
# Wait until each PID, started with `unshare -n`, has its own network namespace. On a
# busy host that can take longer than any fixed sleep, and an interface moved to PID
# before that stays in the namespace it came from.
smoke_wait_netns() {
  local pid own tries
  own=$(readlink /proc/self/ns/net)
  for pid in "$@"; do
    for ((tries = 0; tries < 200; tries++)); do
      [[ "$(readlink "/proc/$pid/ns/net")" == "$own" ]] || continue 2
      sleep 0.05
    done
    echo "no network namespace for process $pid" >&2
    return 1
  done
}
export -f smoke_wait_netns

# smoke_now_ms — milliseconds on the monotonic clock (system uptime).
#
# For measuring a delay inside a smoke. `date +%s%3N` reads the wall clock,
# which an NTP step can move backwards between two readings; that is how a
# smoke once measured a BFD session going Down 115 ms *before* the blackhole
# that caused it. 10 ms resolution. Exported, so the `bash -c` blocks run
# through smoke_ns can call it too.
smoke_now_ms() {
  local up
  read -r up _ </proc/uptime
  echo $((10#${up/./}0))
}
export -f smoke_now_ms

# smoke_kill_leftovers TOKEN
#
# The runner's guard against smokes that leak processes. The runner starts each
# smoke with WREN_SMOKE_RUN=TOKEN in its environment; every process the smoke
# starts inherits it, in whatever namespace, session or process group it ends
# up in. After the smoke has exited, any process of ours that still carries the
# token was started by that smoke and outlived it. Processes without the token —
# an unrelated wren, another test run — are never looked at twice, let alone
# touched.
#
# Prints each leftover, SIGKILLs it, and returns 1; returns 0 if there are
# none. Stragglers get two seconds to finish exiting first.
smoke_kill_leftovers() {
  local token="$1" pids=() p
  for _ in $(seq 1 10); do
    mapfile -t pids < <(_smoke_token_pids "$token")
    ((${#pids[@]})) || return 0
    sleep 0.2
  done
  for p in "${pids[@]}"; do
    printf 'leftover process %s: %s\n' "$p" "$(tr '\0' ' ' <"/proc/$p/cmdline" 2>/dev/null)"
  done
  kill -KILL "${pids[@]}" 2>/dev/null || true
  return 1
}

# Every process owned by us whose environment carries WREN_SMOKE_RUN=TOKEN.
_smoke_token_pids() {
  local token="$1" dir
  for dir in /proc/[0-9]*; do
    [[ -O "$dir" ]] || continue
    _smoke_has_token "$token" "$dir/environ" && echo "${dir#/proc/}"
  done
  return 0
}

_smoke_has_token() {
  local kv
  while IFS= read -r -d '' kv; do
    [[ "$kv" == "WREN_SMOKE_RUN=$1" ]] && return 0
  done <"$2"
  return 1
} 2>/dev/null

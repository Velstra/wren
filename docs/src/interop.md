# Interoperability with FRR and BIRD {#interop}

Wren is tested against independent routing implementations, not only against itself. The interoperability matrix runs each product case below against [FRR](https://frrouting.org/) and [BIRD](https://bird.network.cz/). Each case runs in its own rootless namespaces, with pinned peer versions.

A case does not pass on an Established session alone. Each one checks what Wren did with the peer's routes in three places:

- its BGP RIB (`wren show bgp`);
- the Linux FIB in its namespace (`ip route`, `proto bgp`, the right next hop and device);
- real packets: a ping from Wren's loopback to the peer's loopback, which returns only if both sides installed each other's routes.

Where it matters, the peer's own table and kernel are checked as well. Unauthorized prefixes are checked over a time window, so "not there yet" does not count as "never there". A withdrawn route has to leave the RIB, the FIB and the forwarding path.

## The matrix {#matrix}

| Case | What is checked | FRR | BIRD |
| --- | --- | --- | --- |
| `dual-stack` | eBGP over an IPv4 and an IPv6 session, each carrying its own family. Both loopbacks are in the RIB and FIB and forward. The peer receives exactly one prefix per family. The capture shows no IPv4 unicast on the IPv6-only session, and no session resets. | PASS | PASS |
| `unnumbered` | One session between link-local addresses only. IPv4 is carried with an IPv6 next hop (RFC 8950 extended next hop), IPv6 with a link-local next hop. The kernel route is `via inet6 fe80::2`, and pings work in both families. | PASS | PASS |
| `filters` | An import filter admits one prefix and keeps another out of the RIB and FIB for a full window. An export filter sends one prefix and holds another back. RFC 8212 default-deny on a policy-less eBGP session lets nothing in or out. A denied destination is unreachable. | PASS | PASS |
| `max-prefix` | A session under its limit stays up with every route installed. A session over its limit is closed with a Cease (maximum prefixes), stays down, and leaves nothing in the RIB or FIB. The other session is untouched. | PASS | PASS |
| `bfd` | BGP with BFD at 200 ms × 3. The peer's BFD is blocked: BFD and BGP go down within the detection time, well before the 90 s hold time, and the routes leave the FIB. Unblocked: everything recovers. Then five link flaps: BFD comes back and stays up after each. Timings are recorded in `timing.txt`. | PASS | PASS |
| `evpn` | iBGP L2VPN EVPN with FRR as the VTEP control plane. Type 2 (MAC and MAC/IP), type 3 (IMET) and type 5 (IP prefix) are checked in both directions. Wren's MAC-VRF, IP-VRF and `monitor evpn` stream are checked. So are FRR's kernel FDB entries for Wren's MAC, its flood entry toward Wren's VTEP (from Wren's PMSI Tunnel attribute), and its tenant VRF route with Wren's router MAC. | PASS | N/A |
| `withdraw` | The peer withdraws and re-announces one prefix per family, over sessions that stay up. Wren removes its redistributed statics with a live reload. Each direction is checked in the RIB, the FIB and the forwarding path, with no session reset. | PASS | PASS |
| `restart` | The peer's BGP process is killed. Without graceful restart, Wren withdraws at once and relearns after the restart. With graceful restart (RFC 4724), Wren keeps both families in its RIB and FIB while the peer is away, and the restart completes on End-of-RIB. | PASS | PASS |

The full run against both peers takes about two and a half minutes on a laptop, once Nix has fetched the peers. `N/A` means the case does not apply to that peer by design. The EVPN case is defined against FRR only.

## Run it {#run}

```sh
bash scripts/interop-matrix.sh                       # every case, both peers
bash scripts/interop-matrix.sh --case bfd,evpn --peer frr
bash scripts/interop/dual-stack.sh bird              # one cell, by hand
```

Requirements:

- Unprivileged user, network, mount and PID namespaces (`unshare -Urnm --pid`). Nothing runs as root, and nothing outside the namespaces is touched.
- The `veth`, `vrf`, `vxlan` and `bridge` kernel modules, plus `nf_tables` with the `nft` tool (or `tc` with flower). The EVPN and BFD cases need them.
- Nix with flakes, to fetch the pinned peers. Without it, point `WREN_INTEROP_FRR`, `WREN_INTEROP_BIRD` and `WREN_INTEROP_TCPDUMP` at local installations.

The runner builds `target/debug/wren` if it is missing, or tests the binary named by `WREN`. It writes the evidence to `WREN_INTEROP_OUT`, which defaults to `target/interop/<timestamp>`. A hung case is killed after `WREN_INTEROP_CASE_TIMEOUT` seconds (default 300). The PID namespace takes every daemon of the case down with it.

Each cell is one of:

- PASS
- FAIL
- SKIP: the case could not run. A SKIP is never a pass.
- N/A
- XFAIL: a documented Wren defect, reproduced exactly as documented.

The runner exits with:

- 0 when every cell is PASS, N/A or XFAIL;
- 1 when any cell failed;
- 2 when nothing failed but something was skipped.

### In CI {#ci}

The runner is meant to be the whole CI job. The job needs:

- a Linux runner;
- unprivileged user namespaces allowed (on Ubuntu, `sysctl kernel.apparmor_restrict_unprivileged_userns=0`);
- the modules above loaded, and Nix installed.

It runs `WREN_INTEROP_OUT=interop-evidence bash scripts/interop-matrix.sh` and uploads `interop-evidence/` as an artifact whatever the outcome.

## Pinned versions {#versions}

The peers come from one nixpkgs revision, set as `INTEROP_NIXPKGS_REV` in `scripts/interop/lib.sh`. Moving it is a deliberate change.

| Component | Version |
| --- | --- |
| nixpkgs | `nixos-26.11` at `93e159b2eb4521db5e8710e175eec9cbbe4043c5` |
| FRR | 10.7.1 |
| BIRD | 3.4.1 (`WREN_INTEROP_BIRD_ATTR=bird2` selects 2.20.1) |
| tcpdump | 4.99.7 |

Each run records what it actually used in `versions.txt`: Wren's version and commit, the peers' versions and store paths, the kernel, iproute2 and util-linux.

## Evidence {#evidence}

A run leaves the files below in its evidence directory. Keep the directory with a release.

| Path | Content |
| --- | --- |
| `versions.txt` | Wren version, commit and dirty flag; peer and tool versions; nixpkgs revision; kernel |
| `results.tsv` | case, peer, verdict, seconds, reason — one line per cell |
| `matrix.md` | the matrix, and the reason for every cell that is not PASS |
| `<case>/<peer>/checks.txt` | every assertion of the cell, `ok` or `FAIL` |
| `<case>/<peer>/run.log` | the cell's console output |
| `<case>/<peer>/wren.toml`, `wren.log` | Wren's configuration and log |
| `<case>/<peer>/frr/`, `bird.conf`, `bird.log` | the peer's configuration and logs |
| `<case>/<peer>/capture.pcap` | every packet on Wren's link, or `capture.skipped` with the reason |
| `<case>/<peer>/snap-<phase>/` | at each phase: `wren show bgp`, `show bgp neighbors` and `show routes`; `vtysh` or `birdc` output; both namespaces' routing tables |

## Known limitations {#limitations}

These limits come from what the matrix does, not from what Wren can do. Do not read more into a PASS than the case checks.

- **EVPN route types 1 and 4 are not tested.** These are the Ethernet auto-discovery and Ethernet segment routes, used for multihoming. Nothing here says anything about them. The EVPN case covers single-homed VTEPs with types 2, 3 and 5 only.
- **EVPN is checked in the control plane, plus FRR's kernel.** Wren programs no VXLAN data plane itself (a forwarding-plane consumer does), so no frame crosses a tunnel in this case. The case checks what FRR installs from Wren's routes. It also checks what Wren's MAC-VRF, IP-VRF and `monitor evpn` stream hand to a consumer. EVPN over SRv6 is not covered. The EVPN case runs against FRR only.
- **Graceful restart is tested with Wren as the helper only.** Wren restarting while FRR or BIRD helps is not covered.
- **Locally originated routes are withdrawn through redistributed statics.** A live reload applies static-route changes, so `withdraw` removes Wren's prefixes that way. A changed `[bgp] network` list is not applied by a reload.
- **On an unnumbered link, set `next-hop6` to the link-local address.** BIRD rejects a global `next-hop6` that is not on the shared link (RFC 2545), so the `unnumbered` case uses the link-local.
- **Single-hop BFD in asynchronous mode only.** The measured detection times come from a veth between namespaces, not from hardware.
- **Not in the matrix:** ADD-PATH, route reflection, communities, RPKI, FlowSpec, BGP-LS, the IGPs and multicast. Most of these have smoke tests against Wren itself; see [Coverage and release status](roadmap.md). There is no vendor appliance and no scale or throughput measurement.

## Defects the matrix found {#found}

The first full run found five Wren defects. Each was fixed with a regression test before this page was written:

- The connector re-dialled a peer whose own connection was already Established. FRR takes a second connection from an Established peer as a restart, so it dropped the working session every five seconds.
- IPv4 unicast was sent to peers that had not negotiated it: NLRI, withdrawals, End-of-RIB and route refresh, all on an IPv6-only session.
- The type-3 IMET route carried no PMSI Tunnel attribute, so FRR installed no flood entry toward a Wren VTEP.
- The graceful-restart helper retained routes only when IPv4 forwarding was marked preserved. As a result, IPv6-only sessions and BIRD (which clears that flag until it restarts) were never helped.
- An IPv6 blackhole static stopped Wren at startup with the kernel backend, because the kernel reports such a route as bound to `lo`.

# Interoperability with FRR and BIRD {#interop}

Wren is tested against independent routing implementations, not only against itself. The interoperability matrix runs each product case below against [FRR](https://frrouting.org/) and [BIRD](https://bird.network.cz/). Each case runs in its own rootless namespaces, with pinned peer versions.

A case does not pass on an Established session alone. Each one checks what Wren did with the peer's routes in three places:

- its RIB (`wren show bgp`, or `wren show routes` for the interior protocols);
- the Linux FIB in its namespace (`ip route`, the right protocol, next hop and device);
- real packets: pings between an address behind Wren and one behind the peer, which return only if both sides installed each other's routes.

Where it matters, the peer's own table and kernel are checked as well. Unauthorized prefixes are checked over a time window, so "not there yet" does not count as "never there". A withdrawn route has to leave the RIB, the FIB and the forwarding path.

## The matrix {#matrix}

The results are those of the pinned FRR and BIRD 3. BIRD 2 gives the same result as BIRD 3 in every cell. `XFAIL` is a known Wren defect; see [Open defects](#open).

### BGP {#matrix-bgp}

| Case | What is checked | FRR | BIRD |
| --- | --- | --- | --- |
| `dual-stack` | eBGP over an IPv4 and an IPv6 session, each carrying its own family. Both loopbacks are in the RIB and FIB and forward. The peer receives exactly one prefix per family. The capture shows no IPv4 unicast on the IPv6-only session, and no session resets. | PASS | PASS |
| `unnumbered` | One session between link-local addresses only. IPv4 is carried with an IPv6 next hop (RFC 8950 extended next hop), IPv6 with a link-local next hop. The kernel route is `via inet6 fe80::2`, and pings work in both families. | PASS | PASS |
| `filters` | An import filter admits one prefix and keeps another out of the RIB and FIB for a full window. An export filter sends one prefix and holds another back. RFC 8212 default-deny on a policy-less eBGP session lets nothing in or out. A denied destination is unreachable. | PASS | PASS |
| `max-prefix` | A session under its limit stays up with every route installed. A session over its limit is closed with a Cease (maximum prefixes), stays down, and leaves nothing in the RIB or FIB. The other session is untouched. | PASS | PASS |
| `bfd` | BGP with BFD at 200 ms × 3. The peer's BFD is blocked: BFD and BGP go down within the detection time, well before the 90 s hold time, and the routes leave the FIB. Unblocked: everything recovers. Then five link flaps: BFD comes back and stays up after each. Timings are recorded in `timing.txt`. | PASS | PASS |
| `bfd-multihop` | Multihop BFD with a router in between: iBGP between loopbacks and eBGP multihop, each over IPv4 and IPv6, at 200 ms × 3. Two directly connected iBGP sessions check that both ends choose the same kind, one of them needs `bfd-multihop = true` for BIRD. The peer's BFD is blocked and unblocked, BFD is removed from Wren's neighbours and added again without losing BGP, then each of the router's links goes down and up three times. | PASS | PASS |
| `bfd-multihop-reroute` | Multihop BFD (RFC 5883) at 300 ms × 3 for eBGP between loopbacks over IPv4 and IPv6, with a choice of two routers in between. Both ends change to the other router, then only Wren changes back, then the router in use fails and Wren's route changes within the detection time: no session leaves Up on either end. Without any router left, BFD and BGP go down within seconds. All packets go to UDP port 4784. | PASS | PASS |
| `evpn` | iBGP L2VPN EVPN with FRR as the VTEP control plane. Type 2 (MAC and MAC/IP), type 3 (IMET) and type 5 (IP prefix) are checked in both directions. Wren's MAC-VRF, IP-VRF and `monitor evpn` stream are checked. So are FRR's kernel FDB entries for Wren's MAC, its flood entry toward Wren's VTEP (from Wren's PMSI Tunnel attribute), and its tenant VRF route with Wren's router MAC. | PASS | N/A |
| `withdraw` | The peer withdraws and re-announces one prefix per family, over sessions that stay up. Wren removes its redistributed statics with a live reload. Each direction is checked in the RIB, the FIB and the forwarding path, with no session reset. | PASS | PASS |
| `restart` | The peer's BGP process is killed. Without graceful restart, Wren withdraws at once and relearns after the restart. With graceful restart (RFC 4724), Wren keeps both families in its RIB and FIB while the peer is away, and the restart completes on End-of-RIB. | PASS | PASS |
| `bgp-bfd-flap` | BGP with BFD at 200 ms × 3 over one IPv4 and one IPv6 session. The link goes down for 3 s, three times at each end. Each time every BFD session comes Up once and stays Up, and the routes return. | PASS | PASS |
| `tcp-ao` | Two sessions with TCP-AO (HMAC-SHA-1). With the same key at both ends the session comes up and carries routes in both directions. With keys that differ in the last four characters it stays down. | N/A (no TCP-AO) | PASS |
| `large-table` | 20,000 routes in each direction at once, half IPv4 and half IPv6. Each one is in Wren's RIB and FIB and in the peer's table. The peer then withdraws its routes, and all of them leave. No session is reset. | PASS | PASS |

### Interior protocols {#matrix-igp}

Each side has a network behind it, and in most cases a redistributed static route as well. "Life cycle" means: the routes of both sides are exchanged; a prefix is withdrawn at either end and announced again; the link goes down for 3 s at either end; the peer restarts; Wren restarts.

| Case | What is checked | FRR | BIRD |
| --- | --- | --- | --- |
| `ospf-p2p` | OSPFv2 on a point-to-point link: life cycle, with external routes. | PASS | PASS |
| `ospf-broadcast` | OSPFv2 on a broadcast link: the life cycle, once with Wren and once with the peer as designated router. Both sides name the same router. | PASS | PASS |
| `ospf-mtu9000` | OSPFv2 at MTU 9000: adjacency, routes, and a 9000-byte packet that may not be fragmented. | PASS | PASS |
| `ospf-rid-order` | OSPFv2 when the router with the lower address has the higher Router ID. | PASS | PASS |
| `ospf-auth-text`, `ospf-auth-md5` | OSPFv2 with a password or an MD5 key. A wrong key keeps the adjacency and the routes away, and the right one brings them back. | PASS | PASS |
| `ospf-stub` | A stub area: the default route arrives, external routes do not. | PASS | PASS |
| `ospf-nssa` | An NSSA: external routes of either side as type-7 LSAs, and their translation for the backbone. | PASS | PASS |
| `ospf-nssa-address` | An ASBR in an NSSA loses the first address of its interface. The border router still translates its external route. | PASS | PASS |
| `ospf-forward-addr`, `ospf3-forward-addr` | An AS-external LSA whose forwarding address is not zero. | PASS | PASS |
| `ospf-bfd`, `ospf3-bfd` | OSPF with BFD, over IPv4 and over IPv6 link-local addresses. The peer's BFD goes silent: the adjacency and the routes are gone within 5 s, not after the dead interval. Then six link flaps, as in `bgp-bfd-flap`. | PASS | PASS |
| `ospf-loopback`, `ospf3-loopback` | An address on `lo`, a passive OSPF interface, is a host route at the peer and answers. | PASS | PASS |
| `ospf-lan` | OSPFv2 with three routers on one LAN. The designated router crashes, its backup takes over and keeps the role when the old one returns. Then the new one is cut off without losing its link, so for a while there are two. | PASS | PASS |
| `ospf-parallel`, `ospf3-parallel` | Two parallel links of the same cost: both sides install both next hops. Then the link that carries the traffic fails: down at Wren, down at the peer, and silently. The other one has to take over; a ping every 100 ms measures the outage (`timing.txt`). | XFAIL | XFAIL |
| `ospf-one-way`, `ospf3-one-way` | Wren's packets get lost and the peer's still arrive. Wren gives up the peer's routes once the peer says that it does not hear Wren, and has them again when the link works. | PASS | PASS |
| `ospf-parallel-one-way`, `ospf3-parallel-one-way` | The same on one of two parallel links, the one that carries the traffic: both sides use only the other one, no traffic is lost, and both links are used again when the link works. | PASS | PASS |
| `ospf-quick-restart`, `ospf3-quick-restart` | The peer, then Wren, crashes, is back within a second and announces another external prefix than before. The old one has to go. | PASS | PASS |
| `ospf-planned-restart` | FRR announces a graceful restart, goes on for a few seconds, stops, and comes back. Wren helps (RFC 3623) and does not touch the routes. FRR also has an opaque LSA. BIRD is not covered. | PASS | N/A |
| `ospf-planned-lan-dr`, `ospf-planned-lan-other` | The same with three routers on one LAN. FRR is the designated router, or neither that nor the backup. The routes over the LAN stay, and so does the designated router. | PASS | N/A |
| `ospf-planned-lan-backup` | The same with FRR as the backup designated router. | XFAIL | N/A |
| `ospf-ids` | External networks with the same address and up to four masks come and go one by one, and the others keep their routes. Then Wren restarts with other networks while the peer has the old LSAs. | PASS | PASS |
| `ospf-ids-area` | The same for summaries, with a restart, and for type-7 LSAs that the peer or Wren translates. | PASS | PASS |
| `ospf-restart-changed`, `ospf3-restart-changed` | Wren crashes and is back at once with another external metric and one network less. The peer replaces its old copies, which have the same sequence number. | PASS | PASS |
| `ospf-areas-border`, `ospf3-areas-border` | Three routers in a row and four areas, with Wren as the border router in the middle. Each router gets the networks of the other areas and the external ones of an ASBR in another area. | PASS | PASS |
| `ospf-areas-inside`, `ospf3-areas-inside` | The same with the peer in the middle and Wren behind it. | PASS | PASS |
| `ospf-areas-ring`, `ospf3-areas-ring` | Wren and the peer are both border routers between the backbone and area 1. One of them loses its link in area 1, and its traffic runs over the backbone. Then the router in area 1 crashes: its networks go and do not come back. | PASS | PASS |
| `ospf-areas-nssa` | Wren is the border router of an NSSA with an ASBR in it. The peer in the backbone installs and uses the external route that Wren translates to type 5. | PASS | PASS |
| `ospf-same-address` | Two external networks with the same address and different masks (RFC 2328 appendix E), in both directions; each is withdrawn alone. | PASS | PASS |
| `ospf3-p2p`, `ospf3-broadcast` | OSPFv3: as for OSPFv2. | PASS | PASS |
| `ospf3-lan`, `ospf3-lan-split` | OSPFv3 with three routers on one LAN: the crash and return of the designated router, and the LAN with two of them. | PASS | PASS |
| `ospf3-mtu9000` | OSPFv3 at MTU 9000. | PASS | PASS |
| `ospf3-auth` | OSPFv3 with the authentication trailer (RFC 7166, HMAC-SHA-256), right and wrong key. | PASS | PASS |
| `rip`, `ripng` | RIPv2 and RIPng: life cycle, with external routes. | PASS | PASS |
| `babel` | Babel with IPv6 routes: exchange, restart of Wren and of BIRD. | PASS | PASS |
| `babel-dual` | Babel with IPv4 and IPv6 routes on one link. | PASS | PASS |
| `babel-withdraw` | A prefix is withdrawn at either end and announced again. BIRD sends a retraction; FRR stops announcing, so the route has to expire. | PASS | PASS |
| `babel-flap` | The link goes down for 3 s at either end, and for 20 s. | PASS | PASS |
| `babel-quick-restart` | As `ospf-quick-restart`. With FRR only Wren restarts; see [Known limitations](#limitations). | PASS | PASS |
| `isis` | IS-IS level 2 on a point-to-point link, IPv4 and IPv6: life cycle. BIRD has no IS-IS. | PASS | N/A |
| `isis-v6` | The same with IPv6 only. | PASS | N/A |
| `isis-lan` | IS-IS level 2 with three routers on one LAN. The designated router crashes, Wren takes over and gives the role back. Then the third router is cut off and returns. | PASS | N/A |
| `isis-parallel` | Two parallel LANs of the same cost, IPv4 and IPv6, as `ospf-parallel`. | XFAIL | N/A |
| `isis-attached` | The attached bit (ISO/IEC 10589 section 7.2.9): the default route of a level-1 router towards Wren as level-1-2 router, gone while the other area is cut off, and the same with the roles swapped. | PASS | N/A |
| `isis-auth` | A password and HMAC-MD5 (RFC 5304). A wrong key and no key keep the adjacency and the routes away. | PASS | N/A |
| `link-down-ospf`, `link-down-ospf3`, `link-down-rip`, `link-down-ripng`, `link-down-babel`, `link-down-bgp` | The link in use fails, and there is a second path over another router. The interface goes down at Wren, or loses its carrier while the router keeps it. Traffic has to move within a second. | XFAIL | XFAIL |
| `link-down-isis` | The same for IS-IS. | XFAIL | N/A |
| `link-down-ospf3-bfd` | The same for OSPFv3 with BFD at 200 ms × 3. | PASS | PASS |
| `reinstall` | After the link was down for 3 s, a static route over it is back in the kernel within 3 s. No routing protocol runs, so nothing but the kernel's change brings it back. | PASS | PASS |

`N/A` means the case does not apply to that peer by design. The EVPN case is defined against FRR only. Neither peer has Shortest Path Bridging, so there is no case for it.

## Run it {#run}

```sh
bash scripts/interop-matrix.sh                       # every case, both peers
bash scripts/interop-matrix.sh --jobs 8              # eight cells at a time
bash scripts/interop-matrix.sh --case bfd,evpn --peer frr
WREN_INTEROP_BIRD_ATTR=bird2 bash scripts/interop-matrix.sh --peer bird
bash scripts/interop/dual-stack.sh bird              # one cell, by hand
```

Requirements:

- Unprivileged user, network, mount and PID namespaces (`unshare -Urnm --pid`). Nothing runs as root, and nothing outside the namespaces is touched.
- The `veth`, `vrf`, `vxlan` and `bridge` kernel modules, plus `nf_tables` with the `nft` tool (or `tc` with flower). The EVPN and BFD cases need them.
- Nix with flakes, to fetch the pinned peers. Without it, point `WREN_INTEROP_FRR`, `WREN_INTEROP_BIRD` and `WREN_INTEROP_TCPDUMP` at local installations.

A cell takes between a few seconds and 3 minutes, nearly all of it spent waiting for protocol timers. `--jobs` therefore pays off beyond the number of cores.

The BFD cells are the exception: a session fails when a daemon gets no CPU for its detection time, a few hundred milliseconds. On a busy machine or VM that happens, and the cell then fails without a fault in Wren or the peer. To tell the two apart, run the cell with real-time priority, which every process of it inherits:

```sh
sudo chrt --rr 1 sudo -u "$USER" bash scripts/interop-matrix.sh --case bfd,ospf-bfd
```

A cell that fails with it too is worth a look at its evidence.

The runner builds `target/debug/wren` if it is missing, or tests the binary named by `WREN`. It writes the evidence to `WREN_INTEROP_OUT`, which defaults to `target/interop/<timestamp>`. A hung case is killed after `WREN_INTEROP_CASE_TIMEOUT` seconds (default 300). The PID namespace takes every daemon of the case down with it.

Each cell is one of:

- PASS
- FAIL
- SKIP: the case could not run. A SKIP is never a pass.
- N/A
- XFAIL: a documented Wren defect, reproduced exactly as documented. The case declares which checks may fail and, where it can, a proof of the documented cause. Any other failed check makes the cell FAIL. So does a pass: whoever fixes the defect removes the declaration. `WREN_INTEROP_STRICT=1` ignores all declarations, to test a build with a fix.

The runner exits with:

- 0 when every cell is PASS, N/A or XFAIL;
- 1 when any cell failed;
- 2 when nothing failed but something was skipped.

### In CI {#ci}

`.github/workflows/interop.yml` runs the matrix every night and on demand, once with FRR and BIRD 3 and once with BIRD 2. A pull request runs it only if it changes the matrix. The evidence is an artifact of the run, whatever the outcome.

A job of your own needs:

- a Linux runner;
- unprivileged user namespaces allowed (on Ubuntu, `sysctl kernel.apparmor_restrict_unprivileged_userns=0`);
- the modules above and `dummy` loaded, and Nix installed.

It runs `WREN_INTEROP_OUT=interop-evidence bash scripts/interop-matrix.sh --jobs 32` and keeps `interop-evidence/`.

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
| `<case>/<peer>/snap-<phase>/` | at each phase: the state of the protocol under test (`wren show …`) and `show routes`; `vtysh` or `birdc` output; both namespaces' routing tables |

## Known limitations {#limitations}

These limits come from what the matrix does, not from what Wren can do. Do not read more into a PASS than the case checks.

- **EVPN route types 1 and 4 are not tested.** These are the Ethernet auto-discovery and Ethernet segment routes, used for multihoming. Nothing here says anything about them. The EVPN case covers single-homed VTEPs with types 2, 3 and 5 only.
- **EVPN is checked in the control plane, plus FRR's kernel.** Wren programs no VXLAN data plane itself (a forwarding-plane consumer does), so no frame crosses a tunnel in this case. The case checks what FRR installs from Wren's routes. It also checks what Wren's MAC-VRF, IP-VRF and `monitor evpn` stream hand to a consumer. EVPN over SRv6 is not covered. The EVPN case runs against FRR only.
- **Graceful restart is tested with Wren as the helper only.** Wren restarting while FRR or BIRD helps is not covered.
- **Locally originated routes are withdrawn through redistributed statics.** A live reload applies static-route changes, so `withdraw` removes Wren's prefixes that way. A changed `[bgp] network` list is not applied by a reload.
- **On an unnumbered link, set `next-hop6` to the link-local address.** BIRD rejects a global `next-hop6` that is not on the shared link (RFC 2545), so the `unnumbered` case uses the link-local.
- **Single-hop BFD in asynchronous mode only.** The measured detection times come from a veth between namespaces, not from hardware.
- **At most three routers, all on one link.** Flooding and routes through a transit router, and virtual links, are not covered.
- **Authentication is limited to what Wren has:** passwords and MD5 for OSPFv2, HMAC-SHA-256 for OSPFv3. Wren has no authentication for RIPv2, RIPng and Babel, so there is nothing to test there. FRR has no RFC 5310, so HMAC-SHA-256 for IS-IS is not covered.
- **IS-IS has no life cycle at level 1.** Only `isis-attached` uses that level.
- **OSPFv3 has no stub or NSSA case,** because Wren does not support these areas in OSPFv3.
- **Not every interior protocol gets every event.** `babel` and `babel-quick-restart` do not check a restart of FRR: FRR starts at a random sequence number, and an older one is rightly refused for three minutes.
- **Not in the matrix:** ADD-PATH, route reflection, communities, RPKI, FlowSpec, BGP-LS, Shortest Path Bridging, VRRP and multicast. Most of these have smoke tests against Wren itself; see [Coverage and release status](roadmap.md). There is no vendor appliance and no scale or throughput measurement.

## Open defects {#open}

These are the defects behind the XFAIL cells. The reason in `matrix.md` names the symptom.

| Defect | Cases |
| --- | --- |
| No protocol reacts when an interface goes down or loses its carrier (for OSPF: RFC 2328 sections 9.2 and 10.2). Traffic moves to a second path only when the neighbour or route times out: about ten seconds for Babel, up to 40 s for OSPFv3, about three minutes for RIPv2, RIPng and BGP. BFD at 200 ms × 3 keeps it under a second for BGP, OSPFv2, OSPFv3 and IS-IS (`link-down-ospf3-bfd` checks OSPFv3 in every run). With RIPv2 it takes up to 30 s even then, until the other router sends its next update. RIPng has no BFD. | `link-down-*`, `ospf-parallel`, `ospf3-parallel`, `isis-parallel` |
| OSPF elects the designated router and its backup anew only when a neighbor comes up or goes down, not when one starts or stops declaring itself either of them, or changes its priority (RFC 2328 section 10.5). Wren can then lack the adjacency with the backup, and does not help it through a graceful restart. In this case its routes stay. | `ospf-planned-lan-backup` |

## Defects the matrix found {#found}

The first full run found five Wren defects. Each was fixed with a regression test before this page was written:

- The connector re-dialled a peer whose own connection was already Established. FRR takes a second connection from an Established peer as a restart, so it dropped the working session every five seconds.
- IPv4 unicast was sent to peers that had not negotiated it: NLRI, withdrawals, End-of-RIB and route refresh, all on an IPv6-only session.
- The type-3 IMET route carried no PMSI Tunnel attribute, so FRR installed no flood entry toward a Wren VTEP.
- The graceful-restart helper retained routes only when IPv4 forwarding was marked preserved. As a result, IPv6-only sessions and BIRD (which clears that flag until it restarts) were never helped.
- An IPv6 blackhole static stopped Wren at startup with the kernel backend, because the kernel reports such a route as bound to `lo`.

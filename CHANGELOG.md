# Changelog

All notable changes to Wren are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/), and from `0.1.0` the project
follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Fixed

- **IS-IS and SPB: CSNPs and PSNPs with more than 15 LSP entries are valid.** Before,
  such a PDU was malformed, and wren and FRR refused it. Two parts of a network that
  were joined could miss each other's LSPs until the next refresh. A lost LSP was not
  repaired, and FRR sent its LSPs repeatedly on point-to-point links. Update the routers
  at both ends of a link, because the fault is in the router that sends the PDU.
- **IS-IS: a router can announce more than 31 IPv4 or 18 IPv6 prefixes.** Before, its LSP
  was malformed with more /24 or /64 prefixes than that. Wren neighbours refused it and
  had no routes to that router, or outdated ones. FRR installed only some of the prefixes.
  The LSP for a LAN with more than 23 routers had the same fault, and so did the Hellos
  on a LAN with more than 43 routers. On such a LAN, update all wren routers.
- **IS-IS: purged LSPs leave the database after one minute.** Before, a router kept them
  until it was restarted, and sent them again and again on point-to-point links.
- **IS-IS: the SPF ignores a router whose LSP fragment zero is missing.** That fragment has
  the overload bit. Before, a router that must not carry transit traffic could get some
  until the fragment arrived.
- **IS-IS: redistributed routes that change in quick succession are announced together**,
  once per second. Before, the router sent a new LSP for each of them. A single change is
  still announced at once.
- **IS-IS: a router divides its LSP into fragments.** An LSP has to fit in one packet,
  which is enough for about 180 IPv4 /24 or 100 IPv6 /64 prefixes. A router with more now
  sends up to 256 fragments. When a prefix or a neighbour changes, it sends only the
  fragments that the change affects.
- **IS-IS: two routers with the same system ID no longer flood the network.** They answered
  each other's LSPs without a pause. Now each LSP is answered at most once per second, and
  the log has a warning.

## [0.7.0] — 2026-12-28

### Breaking and behaviour changes

- **BGP with TCP-AO: update both ends together.** Between a wren with the `ao-key`
  correction below and one without it, a session with an `ao-key` stays down until
  both are updated. Sessions with a TCP-MD5 `password` are not affected.
  Check the keys before the update. Two ends whose keys differ only in the last four
  characters used to connect and no longer do. A key of four characters or fewer was
  as good as none, because only its length counted. When the keys do not match, the
  kernel drops the segments: the session stays down, and wren's log does not say why.
- **BGP with `add-path` and `extended-nexthop` on one session: update both ends
  together.** Between this release and Wren 0.6 or older, such a session does not carry
  IPv4 routes correctly (see *Fixed*).
- **The routes of a protocol that failed or was removed are withdrawn at once.** Until
  now they stayed in the kernel, and other protocols went on passing them on, until wren
  was restarted. If a protocol ends with an error, traffic now takes another route or
  none. `wren show reload` is `degraded` then and names the protocol and the error, also
  for a protocol that was not started because its settings were refused, and
  `wren reload` still succeeds, so monitor the state. The log line of a stopped protocol
  is now `engine stopped` with `protocol="ospf"`; it was `OSPF engine stopped`. Adapt
  filters that look for it.
- **BGP: an eBGP neighbor needs a policy in every address family, in both directions.
  Before the update, give each eBGP neighbor with `evpn`, `flowspec`, `srpolicy` or
  `link-state` an `import` and an `export` filter.** RFC 8212 has applied to unicast and
  VPN-IPv4 routes; it now applies to EVPN, FlowSpec, SR Policy and BGP-LS routes as well,
  and without a filter none of them is taken or sent. One filter per direction counts for
  every family. A neighbor that has both needs no change. For one without filters, this
  keeps the other families going and unicast routes out:

  ```toml
  [[filter]]
  name    = "no-unicast"
  default = "reject"

  [[bgp.neighbor]]
  address   = "192.0.2.2"
  remote-as = 65002
  evpn      = true
  import    = "no-unicast"
  export    = "no-unicast"
  ```

  Filters match unicast routes only: this one rejects those, and the routes of the other
  families pass. `require-policy = false` on the neighbor lets the other families pass
  too, but it also starts to exchange all unicast routes in both directions. The log names
  the neighbors without a policy when their session comes up, and `policy-denied` in
  `show bgp neighbors` counts the routes not taken. iBGP is not affected.

### Added

- **`fast-external-failover` in `[bgp]`.** On by default: the session with a directly
  connected external neighbour, or one with a link-local address, ends as soon as its
  link goes down. `false` lets it survive a short interruption.
- **The interoperability matrix covers the interior protocols, and runs in CI.**
  `scripts/interop-matrix.sh` has 76 new cases for OSPFv2, OSPFv3, RIPv2, RIPng, Babel,
  IS-IS, BGP and BFD against FRR and BIRD: exchange, withdrawal, link flaps and
  restarts, judged by the kernel's routes and by packets in both directions. `--jobs N`
  runs cells in parallel. A new workflow runs the matrix every night with FRR, BIRD 3
  and BIRD 2 and keeps the evidence. The defects it found in Wren are fixed and listed
  in `docs/src/interop.md`.
- **IS-IS codec for Shortest Path Bridging (IEEE 802.1aq, RFC 6329), SPBM and SPBV.**
  `wren-isis` reads and writes NLPID `0xC1`, the Multi-Topology TLV (229) and MT IS
  Reachability TLV (222) of RFC 5120, the MT-Port-Cap TLV (143) of RFC 6165 with the
  SPB-MCID, SPB-Digest and SPB-B-VID sub-TLVs, and the MT-Capability TLV (144) with the
  SPB-Inst (CIST root, bridge priority, SPSourceID, ECT-ALGORITHM/Base VID/SPVID
  tuples), SPB-I-OALG, SPBM-SI (B-MAC, Base VID, I-SIDs with T/R bits) and SPBV-ADDR
  sub-TLVs. The SPB-Metric and SPB-A-OALG sub-TLVs are read from, and built for, the
  sub-TLV block of TLV 22 and 222 entries. Unknown and malformed sub-TLVs are kept
  verbatim, and every typed TLV re-encodes byte for byte, so LSPs wren floods on are
  unchanged. TLVs 222 and 229, which other routers send for multi-topology IS-IS, never
  make a PDU fail. A new fuzz target (`isis_spb`) asserts the byte-exact re-encode, and
  `scripts/isis-spb-wireshark-check.sh` has Wireshark dissect an SPB IIH and LSP written
  by wren and checks 48 decoded fields.
- **Shortest Path Bridging computation (IEEE 802.1aq, SPBM and SPBV).** A new crate,
  `wren-spb`, reads one SPB instance (an MT ID) out of a level-1 IS-IS database and
  computes the forwarding state of a bridge: SPBM unicast (B-VID, B-MAC) next hops, SPBM
  source-specific multicast trees per (B-VID, I-SID, transmitter) with their group B-DA,
  SPBV per-SPVID trees, and SPBV group and unicast MACs. Trees are computed with the
  sixteen standard ECT-ALGORITHMs (`00-80-C2-01` to `00-80-C2-10`): lowest cost, then
  fewest hops, then the lowest PATH ID after XOR-ing every Bridge ID byte with the
  algorithm's mask. Links count only when both ends advertise an SPB-Metric, at the
  larger of the two metrics; pseudonodes and overloaded bridges are not transited. A
  diff turns two states into ordered add / replace / remove updates. The tests reproduce
  the FDB tables of RFC 6329 §5 and §6, compare every tree against a brute-force
  enumeration of all paths, and forward frames hop by hop through every bridge's own
  state to check symmetry, the ingress check and one copy per multicast receiver.
- **Shortest Path Bridging in the daemon (`[spb]`, SPBM and SPBV).** A new `[spb]`
  section runs SPB as its own level-1 IS-IS instance on the listed NNI ports, beside and
  independent of `[isis]`: point-to-point adjacencies with the RFC 5303 three-way
  handshake only, NLPID `0xC1`, the nodal B-MAC as System ID. Hellos carry the
  MT-Port-Cap TLV with the bridge's ECT-VID tuples (see the SPT Region entry below for
  when a link carries SPB traffic). LSPs carry SPB-Inst, SPBM-SI, SPBV-ADDR and one
  SPB-Metric per adjacency, split over sub-TLVs, TLVs and up to 256 fragments, never
  cut. Every change is recomputed with `wren-spb` at most once a second. `show spb`,
  `show spb adjacency`, `show spb database`, `show spb fdb [unicast|multicast|spbv]` and
  `show spb path <system-id> [ect <n>]` show the instance; `monitor spb` streams the
  forwarding database (ports resolved) as a snapshot and then changes, for a data plane
  to program. Nothing is programmed into the kernel. The configuration is validated up
  front (duplicate VIDs and I-SIDs, ECT range, SPVID and VID ranges, the reserved I-SID
  `0x0000ff` of erratum 3503, ports shared with `[isis]`, …). Hellos carry the
  SPB-Digest of the agreement protocol (see the entry below). `scripts/spb-smoke.sh`
  runs four bridges in a square, rootless: every FDB must equal the expectation computed
  offline from the same configuration files, the two B-VIDs must take different
  equal-cost paths, `monitor spb` must follow two link flaps, and Wireshark must dissect
  the captured Hellos and LSPs as configured. Cargo feature `spb`, on by default. The
  instance authenticates its PDUs like `[isis]` (`auth-type`, `auth-key`,
  `auth-key-id`), bounds its database (`max-lsps`, default 4096; its own fragments
  always fit), never wraps an LSP sequence number (a fragment at `0xFFFFFFFF` is purged
  and withdrawn for MaxAge + ZeroAgeLifetime, ISO 10589 §7.3.16.1), computes off the
  protocol task within fixed limits, answers CSNP and PSNP requests at a bounded rate,
  and opens a port that is missing at start once it appears. `monitor spb` queues one
  computation's changes as a single item, so a large recompute cannot disconnect a
  client that keeps reading. When the SPSourceID changes, the `+ spb local` line is sent
  again, first in the batch that replaces the trees. At most 262 144 events may wait for
  one client before it is disconnected to resynchronise. Only bridges with a two-way
  path count towards the computation limits, a refused snapshot still withdraws entries
  through ports that went down, a failed computation is retried with a backoff, and a
  port whose interface is replaced is reopened.
- **SPB: the SPT Region (MCID) and SPB use of a link (IEEE 802.1Q-2022 §13.8, §27.4,
  §28.2).** Hellos carry the bridge's real MCID, computed from the B-VIDs (`0xFFC`),
  SPBV Base VIDs (`0xFFD`) and a region-wide SPVID pool (`0xFFF`), as MCID and as Aux
  MCID, in the MT-Port-Cap TLV of MTID 0 whatever the instance's `mt-id`. New `[spb]`
  keys: `mcid-name` (default `"IEEE802.1 SPB Default"`), `mcid-revision` (default 0),
  `spvid-pool` (default `"3600-3999"` when SPBV is configured, else empty; it must
  contain every configured `spvid`, and a configuration whose `spvid` lies outside the
  default loads with a warning) and `mcid-check` (`"strict"`, the default, or
  `"ignore"`, which is not conformant). The IS-IS adjacency now forms by the IS-IS rules
  alone. A link whose neighbour has another MCID, or assigns a Base VID in use to
  another ECT algorithm or mode, or changes one while in use, stays "SPB operationally
  down": it is advertised with SPB-Metric 2^24-1, so no bridge's computation uses it.
  The Hello Use-Flag is the OR of the U bits in the database. `show spb adjacency` shows
  `spb-oper up` or `spb-oper down "<reason>"`; `show spb` shows the MCID, the pool and
  how many links are in SPB use. The golden vectors of IEEE 802.1Q Table 13-2 and the
  §13.8 SPB default configuration are unit tests, and the smoke runs a bridge with a
  mismatched ECT algorithm whose link must be adjacency-up but unused, visible as
  SPB-Metric `0xffffff` in Wireshark. A link held down for a change in use comes back
  once the neighbour undoes it, the VID is unused on both ends, or the adjacency goes
  down; a reload that moves a Base VID in use is applied, with a warning. Adding or
  removing a `[[spb.bvid]]`, changing its mode, or changing `spvid-pool` changes the
  MCID and isolates each bridge until its neighbours have the same change: there is no
  migration through the Aux MCID (§27.4.1, §27.10). Make such changes on all bridges of
  a region at once.
- **SPB SPSourceID and SPVID auto-allocation (`[spb]`).** `sp-source-id = "auto"` and
  `spvid = "auto"` have the bridge allocate the value as IEEE 802.1Q-2022 §27.10
  describes and advertise it with the V bit (SPB-Inst) or the A bit (VLAN-ID tuple).
  Nothing is allocated before the database is acquired (every up neighbour's CSNPs
  describe its whole database and every LSP they list as newer has arrived, or, as a
  bounded fallback, the adjacency has been up for 30 s and no LSP of a new ID has
  arrived through it for 10 s, and in any case after 90 s; a bridge without adjacencies
  waits one holding time); until then SPSourceID 0 and SPVID 0 are advertised, and a
  value already held is kept. The candidate is the §27.10 one, Bridge ID modulo the
  number of free values, from `1`–`0xfffff` and from the region's `spvid-pool` (by
  default the 400 VIDs `3600`–`3999` of §13.8); `spvid = "auto"` needs a non-empty pool.
  Once the database is acquired, a value lost to another bridge is replaced at once,
  without a hold-down, and values held by a purged or aged-out LSP are free again. An
  SPVID or SPSourceID that two bridges advertise belongs to the one with the least
  Bridge ID, and every bridge's SPSourceID counts, not only those of SPBM bridges. An
  auto-allocated value also gives way to a configured one with a greater Bridge ID.
  `show spb` names the bridge that keeps the value and says when two configured values
  need the operator. A bridge that advertises SPSourceID 0 with the V bit set, or with
  SPBM VLANs, is still acquiring the database and is left out of the computation
  (§28.12.5 g); one with only SPBV VLANs may advertise SPSourceID 0 with the V bit clear
  and is a normal bridge. Configured values stay the default. `show spb` marks
  auto-allocated values and says why one is missing; `scripts/spb-smoke.sh` runs one
  bridge with `sp-source-id = "auto"`.

- **SPB loop prevention: the Agreement Digest and the agreement protocol (IEEE
  802.1Q-2022 §13.17, §28.4).** Every Hello carries the SPB-Digest sub-TLV with an
  Agreement Digest (an MD5 signature of every SPB-Metric in the database, summed) and
  each port's Agreement Number, Discarded Agreement Number and V bit. After every
  computation a port that speaks the protocol forwards only what its neighbour has
  agreed to: a multicast tree whose ingress port has not agreed is published without
  replicate-to ports or local delivery (an SPVID tree is withheld), a replicate-to port
  that has not agreed is left out, and a unicast entry through it is withheld, until the
  digests match (or the tree positions are as safe as before). Gating runs off the
  protocol task, after every computation and at most once per 100 ms after Hellos.
  Within one batch, multicast changes precede unicast ones (§27.14.1 b). New `[spb]` key
  `digest-convention`: `"loop-free-both"` (the default), `"loop-free-mcast-only"`
  (unicast is not held back) or `"off"` (nothing is held back; the digest is still sent
  and answered). `show spb` shows the digest, its edge count and how many entries are
  withheld; `show spb adjacency` each port's sent and received fields and whether they
  match, and `digest mismatch since N s` (with one warning in the log) when the digests
  have differed for more than three Hello intervals. Parallel links count as two edges
  each (§28.4.5). Changes that move trees without changing an SPB-Metric (overload, a
  bridge without or newly with an SPSourceID, I-SID membership) are not held back. The
  digest computation is checked against nine hand-computed vectors; a property test
  drives the handshake through random loss, duplication and reordering of Hellos with
  different Agreement Numbers and never sees a false match. A neighbour whose Hellos
  carry no SPB-Digest is never held back, as RFC 6329 §13.2 requires. Otherwise a change
  in the topology holds back the affected entries on that link for the few Hellos the
  handshake takes; each is sent within 100 ms of the change that calls for it. One
  deviation: a Hello whose Agreement Number is three behind the last one agreed is taken
  as reordered and ignored, unless three such Hellos arrive in a row; see
  `docs/src/protocols/spb.md`. The no-false-match guarantee holds between wren bridges;
  against a bridge that follows the standard's procedure literally, a false match stays
  possible, rarely, when Hellos are reordered.
- **`mtu-ignore` for OSPFv2 and OSPFv3.** With `mtu-ignore = true` in `[ospf]` or
  `[ospf3]`, a neighbour whose Database Description names a larger MTU than the
  interface has is accepted. Off by default.
- **`secondary-subnets` for OSPFv2.** With `secondary-subnets = false` in `[ospf]`,
  only the subnet of the first address of an interface is advertised, as in Wren 0.6
  and older. On by default.
- **The cost of a Babel link can be set.** `rxcost` in a `[[babel.interface]]`
  entry (1 to 65534) replaces the default of 256, for example with the 96 that
  BIRD and FRR (`babel wired`) use on wired links. The default is unchanged.
- **Multihop BFD (RFC 5883).** `bfd = true` now works for a BGP neighbour behind
  another router, over IPv4 and IPv6 and in a VRF: the session runs on UDP port 4784,
  from `update-source` or else the address of the BGP session. iBGP neighbours, and
  eBGP ones that `ebgp-multihop` or `ttl-security` allows more than one hop, get such
  a session unless they are on a connected network. `bfd-multihop = true|false`
  overrides that, for peers that decide differently. `bfd-min-ttl` limits the
  distance packets may come from; it defaults to what `ttl-security` allows.
  `[bfd.multihop]` has `min-tx`, `min-rx` (1000 ms) and `detect-mult` (3) of its own.
  Set a key as well (`bfd-auth-type`, `bfd-auth-key`). Without one, whoever can send
  with the neighbour's address can take the session down; `bfd-min-ttl` only keeps out
  senders that are too far away. The log warns about a session without a key.
  Checked against FRR and BIRD (`scripts/interop/bfd-multihop.sh`).
- **BFD in `show metrics`:** `wren_bfd_session_up` for every session and
  `wren_bfd_discarded_packets_total` by reason. `show bfd` has new last columns with
  the kind of session, whether it is authenticated, the lowest TTL it accepts and its
  local address.

### Changed

- **The log says which routes wren removes when it starts.** Wren takes every route with a
  protocol number that it uses as its own, in every table, and removes them at the start.
  That can be the route of another program, such as a gateway set in systemd-networkd or
  NetworkManager, which is `proto static`. The log called all of them left over from a
  previous instance. It now names the first ten with table and protocol number, and counts
  the rest. The handbook says
  [how to keep such a route](docs/src/getting-started.md#existing-routes).
- **BGP: an export filter that adds `no-export` or `no-advertise` no longer holds the
  route back. Check your export filters.** For a route wren originates, such a filter
  used to keep it from the neighbor. The route is now sent with the community, also to
  eBGP peers, as learned routes always were, so that the neighbor keeps it in its AS.
  If the filter is there to hold a route back, let it reject the route instead. Only a
  community the route has before the export filter runs holds it back, also if the
  filter removes it.
- **`wren-bgp`: the RIB shares a path between the prefixes that carry it.** The
  prefixes of one UPDATE have the same attributes, but every table kept a copy per
  prefix. `BgpRib` stores `Arc<Path>`: `RibEvent::Best` and the accessors hand it out,
  and the `update` methods take a `Path` or an `Arc<Path>`.
- **Upgrade both ends of an OSPF link together if its MTU is not 1500.** Wren 0.6
  and older names an MTU of 1500 on every link and rejects a neighbour that names
  more; this release names the real one (see *Fixed*). With only one end upgraded
  the OSPFv2 or OSPFv3 adjacency stays down until the other end is upgraded too:
  - MTU above 1500: the old router rejects the new one, and `mtu-ignore` on the new
    one does not help. If both ends cannot be upgraded together, set both
    interfaces to MTU 1500 first and raise them again afterwards.
  - MTU below 1500 (a tunnel, for example): the new router rejects the old one. Set
    `mtu-ignore = true` on the new one until the other end is upgraded.

  Links with MTU 1500 are not affected. Two wren routers whose interface MTUs differ
  used to become neighbours and no longer do; give both ends the same MTU.
- **Upgrading: wren advertises other networks than before.** Compare the routes on a
  neighbour before and after the upgrade of a router. These change (details below and
  under *Fixed*):
  - OSPFv2 advertises every subnet of an interface, also of a passive one, and not
    only that of its first address. A management subnet on such an interface becomes
    visible to all routers of the area and beyond. Set `secondary-subnets = false` in
    `[ospf]` to keep the old behaviour.
  - `127.0.0.0/8` and `::1` disappear from every protocol.
  - An address on `lo` with a shorter mask, such as `10.255.1.1/24`, becomes a host
    route, here `10.255.1.1/32`. Give `lo` the single addresses the other routers
    need, or add a static route for the network and redistribute it.
  - A `/32` or `/128` inside another subnet of its interface, and an address that a
    `[[vrrp]]` section manages, disappear from RIP, RIPng, Babel, IS-IS and OSPFv3.
  - A subnet whose only address is that of a `[[vrrp]]` section is no longer
    advertised, and OSPFv2 does not run on an interface that has no other address.
    This includes a router that uses the virtual address as its own. Give each router
    an address of its own in the subnet, or priority 255 to the one that owns it.
  - A filter that matches one of these prefixes exactly, for example for
    `redistribute = ["connected"]`, may stop matching. Adapt it to the new prefix.
  - OSPFv3 now uses `lo`. If `lo` is in another area than the other interfaces, the
    router becomes an area border router; move `lo` to their area if it should not.
- **Upgrading: a router in several OSPF areas needs an interface in area 0.** Without one
  Wren is no longer an area border router (RFC 3509, see *Fixed*). It then stops announcing
  the default route into a stub area and the type-7 default into an NSSA, and stops
  translating type-7 LSAs to type 5. Hosts that depend on such a default lose their way out.
  Before the upgrade, give the router an interface in area 0. If no other router is in
  area 0, `lo` is enough, with an address outside `127.0.0.0/8`. A router in a single area
  is not affected.
- **Addresses on a loopback are advertised as host routes.** With `lo` among the
  interfaces of OSPFv2, OSPFv3, RIP, RIPng, Babel or IS-IS, each of its addresses
  is now a `/32` or `/128`, also when it is configured with a shorter mask, and in
  OSPF its metric is 0. No protocol packets are sent on a loopback any more; RIPng
  and Babel logged a warning for each one.
- **Upgrading IS-IS: a level-1 router in a network with a single area loses the
  default route it used to get from wren.** A level-1-2 router now sets the attached
  bit only when its level 2 reaches another area (ISO 10589 §7.2.9.2), no longer for
  every level-2 adjacency. To keep a default route, redistribute one into IS-IS on the
  router that leads out (a static `0.0.0.0/0` or `::/0` and
  `redistribute = ["static"]`), or give the backbone routers an `area` of their own.
- **Upgrading IS-IS: a level-1 router may prefer the default route from IS-IS to one
  from DHCP or a router advertisement.** If its area has a router on both levels, it
  installs a default route through that router with the IS-IS metric, 10 on one link.
  systemd-networkd gives those from DHCP and router advertisements the metric 1024. To
  keep the other default route, give the one from DHCP a metric below that of IS-IS
  (IPv4 only), or set `metric` in `[isis]` above 1024, which the router then also
  announces for its links.
- **IS-IS prefers level 1 to level 2, whatever the metric.** A level-1-2 router took
  the lower metric of the two. Now a level-1 path comes first, then level 2, then a
  prefix that another router leaked down from level 2; only between equals does the
  metric decide (RFC 5302 §3.2, RFC 5308 §5). **Upgrading:** where a prefix is known at
  both levels, a level-1-2 router may use another path than before.
- **Upgrade all routers of a link with OSPFv3 authentication together.** The digest
  of `[ospf3] auth-type = "hmac-sha256"` was not the one of RFC 7166 (see *Fixed*).
  Wren 0.6 and older and this release drop each other's packets, so there is no
  adjacency between them until both are upgraded, and there is no option for the old
  digest. To keep routing in the meantime, remove `auth-type` and `auth-key` from
  `[ospf3]` on every router of the link first and set them again after the upgrade.
  Links without OSPFv3 authentication and OSPFv2 are not affected.
- **Upgrade all wren routers of an OSPFv2 NSSA together, its area border routers
  included, and those with no interface in it first.** The type-7 LSAs of this release
  name a forwarding address (see *Fixed*). Wren 0.6 and older ignores an external
  route that does, also after its translation to type 5. The other way round, a border
  router with this release does not translate the type-7 LSAs of an older router,
  which name none: if it is upgraded before the ASBRs of the NSSA, their external
  routes are missing in the whole AS until the ASBRs follow. OSPF without an NSSA is
  not affected.
- **`external_routes` in `wren_ospf::spf` and `wren_ospfv3::spf`, and
  `wren_ospf::spf::nssa_routes`, take the `ForwardingPaths`** to look a forwarding
  address up in, a source change for code embedding the crates. `compute` and `routes`
  there take the Full neighbors on point-to-point links (`P2pNeighbor`), and
  `NeighborAction` in both crates has a new variant, `AdjacencyDown`.
- **Routes to loopback, multicast and IPv6 link-local destinations are no longer
  learned.** Whatever protocol brings a route within `127.0.0.0/8`, `::1`,
  `224.0.0.0/4`, `ff00::/8`, `fe80::/10` or `::ffff:0:0/96` (IPv4-mapped), or a host
  route to the unspecified address, wren keeps it out of the routing table and logs one
  warning per source and hour. An EVPN type-5 route to them does not enter an IP-VRF.
  Before, a neighbour that announced `127.0.0.1/32` got it into the routing table.
  FlowSpec rules are not checked. Static routes to them stay possible, and
  `169.254.0.0/16` is learned as before.
- **Upgrade both ends of a BGP session with multihop BFD together.** That is iBGP
  between loopback addresses and any neighbour behind another router. With only one end
  upgraded BFD stays Down and BGP keeps running on its hold timer alone, so a failure is
  noticed later. If the two routers share a link and their routes to the loopback
  addresses have a preferred source (`src`), `bfd-multihop = false` on the upgraded one
  keeps BFD up until the other one follows. Routes from wren have no preferred source,
  and for a neighbour behind another router the setting does not help. FRR and BIRD
  expect port 4784 here.
- **A reload applies the BFD settings of BGP neighbours.** They were read at start
  only, so a neighbour added by a reload had no BFD. Sessions of neighbours whose
  settings did not change are not touched.
- **BFD discriminators are random** instead of counted from 1 (RFC 5880 §6.3).

### Fixed

- **A static route that is not installed is not passed on.** While the kernel refuses a
  static route, for example because its uplink has no address, protocols that
  redistribute static routes do not announce it, also right after the start. Other
  routers therefore do not send traffic that this one cannot forward. A learned route
  for the same prefix is used until the static one can be installed. This includes
  `redistribute-static` of OSPFv2 and OSPFv3, and a reload that changes static routes
  does not restart OSPFv2. A static route that the kernel cannot write for another
  reason, such as a lack of memory, is not passed on either, and `wren reload` fails.
- **An instance redistributes the routes of its own table only.** OSPF, OSPFv3, IS-IS,
  RIP, RIPng, Babel and BGP announce what `redistribute` and `redistribute-static` name
  from the table they run in: the main table, or the table of their `vrf`. A change to
  the same prefix in another table does not affect the announcement, and it does not
  start OSPF again. To announce the routes of a VRF, run the instance in that VRF, or
  use the VPN export of BGP. OSPFv3 and RIPng have no `vrf` setting and always use the
  main table.
- **A reload starts a protocol that stopped with an error again.** A reload that did not
  change its settings left it down. BGP, IGMP, MLD and PIM still need a restart of wren.
- **`wren reload` answers when the protocols follow the new configuration.** It did not
  wait for them. If it starts a protocol, it waits another 0.3 seconds, so an error that
  stops the protocol at once is in the answer.
- **`wren reload` no longer reports a finished reload as `superseded`.** That happened if
  the next one, for example by `SIGHUP`, began right after it, and `wren reload` failed.
- **Connected networks are no longer passed on after RIP, RIPng, Babel or IS-IS has left
  the interface.** With `redistribute = ["connected"]` they stayed when a reload removed the
  protocol or took the interface out of its list, until wren was restarted. If two
  protocols are on an interface, its network now stays until both have left.
- **The routes of a stopped protocol no longer stay behind.** See *Breaking and behaviour
  changes*, and `docs/src/monitoring.md` for what a reload does not clear up yet.
- **Wren keeps the kernel up to date with more than about 120,000 routes.** Reading the
  kernel's table back was limited to 8 MiB, and routes of other programs and tables
  count as well. Beyond that wren changed no route in the kernel any more, although its
  neighbours still got every change, and only a repeated warning in the log said so. With
  such a table in the kernel, for example after a crash, wren did not start either. The
  limit is now 256 MiB, and a readback asks for the name of an interface once instead of
  for every route, which used up most of the 5 s it may take. Tested with 200,000 routes
  from one neighbour, and with a start while they are in the kernel. Larger tables load
  slowly, and a full Internet table is not tested.
- **A reload says which BGP changes it does not take over.** A reload adds and removes
  neighbors. Every other change to BGP takes a restart of wren, and the log says so at
  each reload: a change to a neighbor that stays, with its filters but not its BFD
  settings, to the rest of `[bgp]`, the router ID, the VPNv4 settings of a `[[vrf]]` or
  the filter of `[export] bgp`.
- **BGP: a reload also counts for the neighbors that connect to wren.** The part that
  accepts connections follows the configuration: a neighbor that a reload adds can
  connect, also with `passive = true` and with a password or TCP-AO key, and one that a
  reload removes is refused. Two cases need a restart of wren, and the log names them: an
  IPv6 neighbor while wren listens on IPv4 only, and any neighbor while wren does not
  listen at all. Connections from a neighbor whose key the kernel does not take are
  refused.
- **Changing or removing many IPv4 routes took minutes and cut the traffic
  meanwhile.** Before it removed a route with metric 0, wren read all routes back
  from the kernel, once per route: a new gateway for 2,000 static routes took 23 s,
  and of 10,000 not a tenth was removed after 90 s. Removals in a row now share what
  was read, for 0.1 s or, with many routes, for about as long as reading takes, and
  10,000 routes take a few seconds. As before, wren looks for the exact route first, so
  as not to remove one of the same prefix with another metric.
- **A route that changes no longer disappears first.** wren used to remove every
  route that differed from the wanted one and to install the new ones afterwards, so
  a new gateway or metric left each destination without a route in between, IPv6
  included. It now replaces a route in place, or installs the new one and then
  removes the old one. Routes that are to go are still removed before anything is
  installed, and `wren monitor routes` reports a change as one update instead of a
  withdrawal and an update.
- **BGP with TCP-AO did not use the last four characters of the `ao-key`.** Wren
  handed the key to the kernel four bytes late, so the kernel read four zero bytes and
  then the key without its end. Two keys that differed only there were the same key, a
  key of more than 76 characters was refused, and a session with another
  implementation did not come up. The kernel now gets the whole key.
- **BGP did not listen when an IPv4 neighbour had a key and another neighbour an IPv6
  address.** The kernel refused the `password` or `ao-key` of the IPv4 neighbour on
  the socket for both address families, and wren went on without that socket. No
  neighbour could connect, and sessions came up only where wren connected itself.
- **A reload by `SIGHUP` is no longer lost while wren is busy.** While routes were
  written to the kernel the signal was refused with a line in the log, and a changed
  file never took effect. It is now remembered: one reload follows, however many signals
  came, with the file as it is then. It also gets its turn when protocols send updates
  without a pause, which held up the protocol part of an accepted reload as well.
- **`wren reload` waits for a busy daemon.** While routes were compared with the kernel or
  written to it, at least every 15 seconds, the command failed with `busy`, and whoever
  ran it had to try again. It now asks again for up to 20 seconds and fails with `busy`
  only after that. Every other refusal is reported at once. Several `wren reload` at the
  same time no longer refuse each other, and one that was killed no longer stands in the
  way of the next.
- **`SIGHUP` during startup no longer ends the daemon.** Until all static routes were
  installed there was no handler for the signal. It now leads to a reload once wren runs.
- **BFD in a VRF.** With `vrf` set on a protocol, its BFD sessions never came up:
  the packets left through, and were received from, the default VRF. BFD now
  opens sockets of its own in every VRF it has a session in, which also works
  with `net.ipv4.udp_l3mdev_accept` off, and the same peer address in two VRFs is
  two sessions. Sessions to a link-local address on an interface in a VRF did not
  come up either. `show bfd` has a new last column with the VRF's routing table.
- **BFD gave up on a peer it could not reach at first.** Without a route to the
  peer when the session was created, as at boot, the session was not tracked at
  all until the daemon restarted. It is now listed as Down and tried again with
  every packet due. Its socket is opened anew until the session is Up, and later
  when it can no longer send, so that a new route, source address or VRF device is
  used. The first packet no longer waits for a
  second, and the source port is one of those RFC 5881 §4 reserves (49152 and up).
- **Removing a BFD session no longer looks like a failure to the peer.** Wren stopped
  sending without a word, so the peer ran into its detection time and took down
  whatever used the session. It now gets the state `AdminDown` (RFC 5880 §6.8.16).
- **BFD opens fewer sockets.** A session that is not up opened a new one for every
  packet, which a peer could cause at any rate; now at most every 700 ms. The receive
  sockets of a VRF are closed after its last session.
- **A BFD failure takes down the neighbour on its own link only.** Two links can have
  a neighbour with the same link-local address. OSPFv3, IS-IS and Babel were told the
  address only and dropped the neighbour on both links when one failed.
- **An authenticated BFD session came back after an outage only by chance.** wren
  kept the peer's last sequence number for good. A peer that restarted with another
  one, as BIRD does, or whose packets were lost for longer than the replay window
  (3 × `detect-mult` packets) was refused until wren restarted. The number is now
  forgotten after twice the detection time (RFC 5880 §6.8.1). wren's own numbers start
  at a random value instead of 1, so packets from before a restart do not fit again.
  The session then goes on with another discriminator, so that recorded packets cannot
  bring it up again.
- **An unusable BFD key refuses the configuration.** With an unknown `auth-type`, or
  without a key, `[bfd]` ran without authentication and a BGP neighbour with the key of
  `[bfd]`; an error or a warning in the log was all. Now wren does not start with it, a
  reload keeps the running configuration, and `wren check` reports it.
  **Upgrading:** run `wren check` with the new version first. It also refuses
  - a neighbour with only `bfd-auth-key-id`, or with `bfd-auth-key` but no
    `bfd-auth-type`. The rest was never taken from `[bfd]`: the neighbour used the key of
    `[bfd]` as a whole, and that is what removing the lines keeps.
  - such options on a neighbour with `bfd = false`, or while `[bgp]` is disabled.
- **The log says why a reload was refused.** It had only "invalid configuration".
- **Errors in the configuration do not repeat what may be a key.** They have the position
  in the file, the name of a missing option, and for an unknown option or `auth-type` what
  is allowed. `wren check` on a terminal still shows the line.
- **BFD used a whole CPU when Echo was configured but not possible.** Without
  `CAP_NET_RAW` the Echo sockets cannot be opened; the engine then spun as soon as
  a session was Up. Such sessions now run without Echo, and `show bfd` says so.
- **Security: BFD accepts single-hop packets from the link only.** wren sent its
  Control packets with a TTL / Hop Limit of 255 but did not check it on packets it
  received, as RFC 5881 §5 requires, so a packet forged from beyond the link could
  take a session down or hold it up. A packet that did not arrive with 255 is now
  discarded, over IPv4 and IPv6 and for authenticated sessions too. So is one that
  arrives on another interface than the one whose connected prefix holds the peer; a
  peer on no connected prefix (loopback peering, an unnumbered link) is checked by
  TTL alone. Only packets and prefixes in the peer's own VRF count, as another VRF can
  reuse the address. Returned Echo packets are recognised by address, interface, TTL and an
  outstanding, unpredictable sequence number; before, a neighbour's own Echo could
  pass for one of ours, so a neighbour that did not return Echoes went unnoticed.
  `show bfd` counts the discarded packets and the log mentions them at most once a
  minute. `bfd = true` on a BGP neighbour behind another router worked by accident;
  it now takes a multihop session, see above.
- **BGP: sessions stay up with large tables.** Each session has a table of the routes it
  has yet to announce, where it had a queue of 256 commands that a peer announcing some
  thousand routes filled. A route that changes again replaces its waiting entry, so a
  slow peer costs at most one entry per route and delays neither the other peers nor
  the central BGP task. It is reset only when it takes no data for the hold time, and a
  peer that reads slowly but steadily keeps its session. Further effects:
  - Routes with the same path attributes share an UPDATE, for learned routes too. EVPN,
    FlowSpec, SR Policy and BGP-LS routes are split to the message size.
  - End-of-RIB (RFC 4724) follows exactly the initial table, however much changes
    meanwhile, and for an ADD-PATH peer it follows all paths, not only the best.
  - A ROUTE-REFRESH (RFC 2918) is answered for the address family it names, in every
    family wren speaks, and with every path for an ADD-PATH peer.
  - A prefix that is both originated and learned is always announced as originated. When
    the originated one goes, the learned one is announced.
  - A route whose path attributes leave no room for it in a message is not announced
    (RFC 4271 §9.2), with a warning, instead of being sent in an oversized message.
- **BGP: wren dials a peer only while it has no session with it,** also when the central
  BGP task is busy with a large table. A second connection next to a working one can end
  both: a peer with graceful restart (RFC 4724) takes it for a restart and closes the
  first, and wren closes the second as a collision. Also, a new connection replaces one
  that has already ended, and an UPDATE that a replaced connection left behind is
  ignored.
- **BGP: a session reads, writes and keeps its timers independently.** A KEEPALIVE goes
  out on time while the central BGP task is busy, and waits for the message being
  written and for no other. A peer that does not read is still heard, and the Hold Timer
  of a peer stands still while it is wren that is not reading.
- **BGP: a session no longer resets itself with "bad BGP marker" under load.** The
  session waits for the next message beside its timers and its command queue. When
  one of those was ready first, the part of a message already read was thrown away,
  so the rest of it was taken for the next header. A peer sending many UPDATEs hit
  this within milliseconds and could loop for good. Received bytes now stay in the
  session's buffer.
- **BGP: a route that stops being exportable to a peer is withdrawn from it.** wren
  announced nothing when a route the peer already held could no longer be sent to it,
  and the peer kept the old version for as long as the session lasted. That
  concerned a best path that gained NO_EXPORT or NO_ADVERTISE, moved to the peer
  itself or to an iBGP path that may not be reflected, came to be rejected by the
  export filter or by the Only-To-Customer rules (RFC 9234), or got a next hop the
  peer cannot be given. Each session now records what it has announced (RFC 4271
  §3.2, §9.1.3), for IPv4 and IPv6 unicast, EVPN and VPN-IPv4. Further:
  - When the best EVPN route moved from one peer to another, neither of the two
    was told, and after a withdrawal the other peers got the remaining route with an
    empty next hop.
  - ADD-PATH peers are told when paths leave because a neighbour was removed or
    exceeded `max-prefix`, a graceful restart ran out, or RPKI data changed. The
    Only-To-Customer rules now apply to them too.
  - A graceful restart that ran out, and an RPKI change, removed only the paths
    received without an ADD-PATH Path Identifier.
  - A peer that exceeds `max-prefix` loses its EVPN, FlowSpec, SR Policy and BGP-LS
    routes as well, and an ADD-PATH peer also hears of the routes that the UPDATE over
    the limit withdraws.
  - The end of a learned route no longer withdraws a route wren originates for the
    same prefix.
  - Withdrawals of many prefixes are split to the 4096-octet message size.
- **BGP: IPv6 FlowSpec rules are read as IPv6.** An IPv6 prefix in a rule carries an
  offset between its length and its bits (RFC 8956), which wren did not know. It now
  installs such rules with their IPv6 prefix, and they appear in `show bgp flowspec` and
  `monitor flowspec`. A rule with an offset other than 0 is valid, but wren cannot use
  it: it ignores that rule, names the neighbour in the log once per session, and takes
  the other rules of the UPDATE.
- **BGP: routes are taken only for address families that the session negotiated.** A
  session negotiates a family when both ends announce it (RFC 4760). IPv6 unicast is
  always announced; VPN-IPv4, EVPN, FlowSpec, SR Policy and BGP-LS are with `vpnv4`,
  `evpn`, `flowspec`, `srpolicy` and `link-state` on the neighbour. Announcements and
  withdrawals of any other family are ignored; the log names the neighbour and the
  family once per session. The session and the rest of the UPDATE are not affected, nor
  is IPv4 unicast.
- **BGP: an announcement wren may not use takes the peer's earlier one with it.** An
  UPDATE replaces what the peer announced for the same prefix. When the new version
  failed a loop check (AS_PATH, confederation, ORIGINATOR_ID / CLUSTER_LIST) or was
  a route leak by RFC 9234, wren ignored it and kept forwarding along the old one,
  which the peer no longer offered. The same went for an EVPN or VPN-IPv4 route
  whose new next hop cannot be used.
- **BGP: a malformed UPDATE withdraws all routes it names, not only the IPv4 ones.**
  When an attribute was malformed or a mandatory one was missing, wren withdrew the
  routes in the IPv4 NLRI field and forgot those in MP_REACH_NLRI and
  MP_UNREACH_NLRI: IPv6, IPv4 with an IPv6 next hop, EVPN, VPN-IPv4, FlowSpec,
  SR Policy and BGP-LS routes stayed in use (RFC 7606 §2). What was left of such an
  UPDATE could also pass for the IPv4 End-of-RIB marker and end a graceful restart
  early. A VPN-IPv4 UPDATE without ORIGIN or AS_PATH was accepted; it is now a
  withdrawal, as for the other families.
- **BGP: an UPDATE whose routes cannot be read resets the session.** Without knowing
  the routes, wren cannot withdraw them, and the ones announced before stayed in use.
  RFC 7606 asks for a reset where MP_REACH_NLRI or MP_UNREACH_NLRI is repeated, cut off,
  or has wrong flags, a next hop of a wrong length or a route that does not parse, and
  where an UPDATE with an error names no route at all. The next hop length is now also
  checked for EVPN, SR Policy and BGP-LS; wren itself announced SR policies without one
  and now sends its address. The peer gets the NOTIFICATION for it, which
  it did not before when the IPv4 fields were unreadable, the log shows the message, and
  a graceful-restart helper keeps none of the peer's routes.
- **BGP: fewer errors withdraw routes or end the session.** Of a repeated attribute,
  the first one counts and the others are dropped (RFC 7606 §3 g). A BGP-LS NLRI of an
  unknown type (§5.4), or a FlowSpec rule with an unknown component, no longer spoils
  the others in the same UPDATE.
- **BGP: a malformed UPDATE is logged.** Wren withdrew routes for it without a word. It
  now logs the error, the routes withdrawn and the message (RFC 7606 §6), at most once a
  minute for each session, with the number of those it left out.
- **BGP: an EVPN route is identified without its labels, ESI and gateway.** RFC 7432
  §7.1 and §7.2 and RFC 9136 §3.1 treat these fields as attributes of the route. wren
  took them for a part of its key, so a route announced again with another label or, for
  a MAC or a prefix, another ESI stood beside the old one, and a withdrawal that did
  not repeat them left the route in place.
- **BGP: `add-path` works together with `extended-nexthop`.** IPv4 routes in
  MP_REACH_NLRI and MP_UNREACH_NLRI carry a path identifier each when ADD-PATH is
  negotiated (RFC 7911 §3). Wren took the identifiers for prefixes and installed routes
  the peer never announced, among them a default route. It sent none itself, which FRR
  answers by ending the session, again and again.
- **BGP: IPv4 routes in MP_REACH_NLRI with an IPv4 next hop are used.** RFC 4760 §3
  allows them; wren ignored them silently and kept an older route to the same prefix.
- **BGP: IPv4 routes with an IPv6 next hop (RFC 8950) can be withdrawn in
  MP_UNREACH_NLRI.** wren ignored such a withdrawal and kept the route. After a
  graceful restart it also flushed these routes at End-of-RIB although the peer had
  announced them again, and they did not count towards `max-prefix`.
- **BGP: a session that ended on its own is no longer logged as "command queue
  full".** The warning now means what it says.
- **RPKI-RTR: a refresh that falls into a half-received PDU no longer breaks the
  connection to the cache.** The same defect as above, in the RTR client.
- **BFD: a session no longer drops 0.9 s after coming Up against a peer that
  polls.** wren answered a Poll with its next periodic packet instead of at once
  (RFC 5880 §6.8.7), and kept the 1 s interval of the peer's Down state for that
  packet although the peer had already lowered its Required Min RX Interval
  (§6.8.3). FRR sends once a second until the Final arrives while its fast timers
  already set the Detection Time, so the session could expire right after Up, and
  with OSPF or BGP on top the adjacency could loop: Full, BFD Up, BFD Down, again.
  The Final now goes out as soon as the Poll is read, and a changed interval counts
  from the last packet sent.
- **BFD: further RFC 5880 / 5882 corrections.** wren starts a Poll Sequence of its
  own when coming Up lowers its Desired Min TX Interval (§6.8.3). A packet whose
  Your Discriminator names another, for example a former, session is discarded
  (§6.8.6); it could bring the new session Up. A peer that takes BFD
  administratively down no longer makes the routing protocols drop the neighbour
  (RFC 5882 §4.2). A peer heard while the session was Down that then fell silent
  left an elapsed detection timer armed, and the BFD task busy-looped until the
  next packet.
- **IS-IS: a router with a working level 2 no longer takes a default route from the
  attached bit.** Two level-1-2 routers in one area sent each other everything
  neither had a route for, and passed the default route on into level 2. Only a
  router without a level-2 adjacency follows the bit now, and an advertised default
  route comes before it (ISO 10589 §7.2.9).
- **IS-IS takes the attached bit back when level 2 no longer reaches another area.**
  The level-1 LSP was not sent again when that changed, so level-1 routers learned of
  it up to 15 minutes late. See *Changed* for when it is set.
- **IS-IS routes reach the kernel when a neighbour has more than one address.**
  Wren took the next hops of a neighbour from the interface addresses in its LSP,
  which are those of the whole router: a loopback address, or the address of
  another link, became a next hop, and the kernel refused the route. IPv6 next hops
  had no interface, which the kernel refuses for link-local addresses. A next hop is
  now the address from the neighbour's Hellos on the outgoing interface, always with
  that interface. For IPv6 that is the link-local address, where it was a global one if
  the neighbour had any. Parallel links to one neighbour give one next hop each, also when
  they are LANs, where one of them could be lost before. A neighbour without an
  address of a family gives no routes for that family, neither for itself nor for
  the routers behind it. On a LAN the same goes for one whose IPv4 addresses are all
  outside the networks of the link; wren warns once about it. BFD sessions use the
  same address.
- **IS-IS gives IPv4 routes over unnumbered point-to-point links.** If the neighbour's
  address is on no network of the link, wren installs the route with the interface and
  the `onlink` flag, so nobody has to add a route to the neighbour by hand. An interface
  without an IPv4 address announces the router's own `/32`, from the first of its IS-IS
  interfaces that has one. If both ends have a link-local IPv6 address there, BFD uses
  it, so that parallel links do not share a session. `wren show routes` marks these next
  hops with `onlink`. For programs that use `wren-core`: `NextHop` has a new field,
  `onlink`.
- **IS-IS: IPv6 routes through wren reach the kernel of an FRR router.** Wren listed
  all IPv6 addresses of an interface in its Hellos, a global one first. FRR took that
  one as next hop and did not install the route. A Hello now lists the link-local
  addresses only, and an LSP all others (RFC 5308 §3). Older wren versions still take
  their next hop from the LSP: give an upgraded router a global IPv6 address on each
  link to an older neighbour, or that one has no IPv6 routes through it. An address on
  a loopback is not enough.
- **IS-IS: a leaked prefix disappears when its router is gone.** With
  `l2-to-l1-leaking = true`, a level-1-2 router leaked its own copy of a prefix back to
  the level it came from, and two such routers also did it with each other's. The
  prefix stayed advertised, and routes pointed at it, for as long as one of them ran.
  Wren now leaks only the route it uses itself, and never sends a prefix up again that
  came down to level 1 (RFC 5302 §3.1). Nor does it fall back to a leaked prefix when
  its better path has no usable next hop: the two routers could send packets in a loop.
- **IS-IS on a LAN: a router no longer keeps an empty LAN ID for good.** The
  designated router names the LAN in its Hellos only after it has elected itself.
  A neighbour whose adjacency came up before that took the empty ID and never
  looked again, so its LSP pointed at a LAN that does not exist and no route led
  over that link. Whether it happened depended on the timing of the first Hellos.
  Wren now follows the LAN ID the designated router announces, and its own LSP
  follows every change of the designated router.
- **IS-IS on a LAN: a change of the designated router no longer interrupts the traffic
  of the others.** All routes over the LAN were withdrawn until the new one had named
  the LAN in a Hello, for 11 s in a test with the default interval. Wren now keeps the
  LAN ID of the former designated router until the new one has named its own, and then
  lists both until every neighbour uses the new one. A Hello goes out at once when a
  neighbour appears or disappears or the LAN ID changes, and the designated router
  sends its Hellos three times as often, with a third of the holding time, so that its
  failure is noticed sooner (ISO 10589 §8.4.3).
- **OSPF: an AS-external LSA described in a stub or not-so-stubby area restarts the
  exchange (RFC 2328 §10.6).** Wren asked for it and dropped the answer, so the
  adjacency stayed in Loading.
- **OSPF: an update that ends in a bad LSA no longer loses the good ones before it.**
  When a neighbour answered a request with an instance Wren already had, the
  exchange was started over at once. What had been installed from the same packet was
  then not acknowledged or passed on to other neighbours, and the routes were not
  computed again.
- **OSPFv3: a Link-LSA answers the requests to every neighbour on the link.** With
  several neighbours on a LAN, the first copy left the requests to the others open,
  and their copies started those exchanges over.
- **HA witness: a commit that takes longer than the lease no longer fences
  both members.** If the owner was busy applying a configuration until its lease
  had expired, the witness refused it because its policy had changed. With an
  empty peer, which cannot take over, nobody forwarded until an agent was
  restarted. The owner is now granted its new policy as long as it holds the
  state of the current term.
- **IS-IS: neighbours no longer keep an LSP from before a restart.** After a restart the
  sequence numbers begin again and soon meet the ones the neighbours still hold. At an
  equal number they keep the copy with the larger checksum, and the restarted router
  ignored that copy when it came back, so its old content could stay in the domain until
  the next refresh (up to 15 minutes). It now originates a newer LSP, also for the
  pseudonode LSP of a LAN on which it is the designated router, which it never reclaimed
  before.
- **HA witness: a healthy member no longer stays fenced because the other one
  is broken but still talks.** After a double fault (one member without its
  data links or its agent, the other restarted and therefore empty) nobody
  forwarded until the broken member was repaired. The witness now lets the
  healthy member start with an empty connection table once the other has been
  unable to serve for the peer silence interval (10 s by default). While the
  broken member still holds connection state, the healthy one must also have
  asked without a break for that interval. Authority still moves only after the
  outstanding lease has expired. Update the witness and both members: an older
  member that lost a data interface does not report the state it holds, so the
  extra wait does not apply to it.
- **Routes return as soon as the link does, not up to 15 s later.** Linux
  removes gateway routes when a link or an address goes away. Wren noticed only
  at its next periodic pass, so every flap of an uplink cost up to 15 s of
  connectivity beyond the outage itself. It now follows the kernel's link,
  address and route changes and restores its routes about 0.1 s after they
  become possible again: all protocols, IPv4 and IPv6, and VRF tables. A route
  deleted or replaced by hand is put back as promptly; before, that also took
  up to 15 s. Bursts are answered once, a flapping link costs at most one
  comparison per second after the first ten, lost notifications cause a full
  comparison, and the 15 s pass stays as a safety net.
  `scripts/fib-reinstall-smoke.sh` checks this against the kernel.
- **`route installation pending` no longer floods the log.** It is logged at
  most once a minute per route (it was every 15 s) and for ten routes per pass
  with a count of the rest, names the table, and `pending route installed`
  marks the return.
- **A link without carrier no longer stops all route repair.** When a cable is
  pulled, Linux keeps the routes of that link and marks them `linkdown`. Wren
  took the mark for an unsupported route and discarded the whole readback, so
  until the carrier returned it restored no route on any link, and reloads
  stayed pending. The mark is now ignored, as it already was for multipath
  routes.
- **An unreachable gateway no longer keeps wren from starting.** If the kernel
  refused a single static route at startup, because the uplink had no cable or
  no address yet or an interface did not exist, the daemon exited, and with it
  every protocol. It now starts, installs what is possible, and adds the rest
  about 0.1 s after the kernel accepts it. Until then `show routes` marks the
  route `pending` with the reason, and `show reload` reports `state degraded`, `detail applied;
  1 route pending` and a `failed-route` line. Routes that change while wren reads them, as they do
  during boot, no longer end the start either. Errors in the configuration, a
  kernel table that stays unreadable and a missing `CAP_NET_ADMIN` still do.
  `scripts/startup-unreachable-smoke.sh` checks this.
- **A multipath route keeps the paths that are left.** When the interface of
  one path was deleted, Linux refused the whole route, and an IPv6 route it had
  kept with the remaining paths was even withdrawn, so the prefix was
  unreachable although other paths worked. Wren now installs the paths the
  kernel takes, shows them as `installed 1/2` in `show routes`, and returns to
  the full set with the interface. No write lacks a path that works, and a
  request that fails for another reason, such as a lack of memory, leaves the
  route as it is. A dead next hop is found out once per comparison, not once
  per route. A route that gains a path is extended in place instead of being
  withdrawn first. `scripts/ecmp-partial-smoke.sh` checks IPv4 and IPv6.
- **A static route the kernel refuses no longer makes reloads fail.** While it
  refused any static route, `wren reload` waited 30 s and failed, and changed
  protocol settings did not apply. The reload now succeeds with `state degraded`
  and names the route, also one that it adds or changes. A script that has to know
  whether every route is installed looks for `state converged`.
- **IPv6 multipath routes are no longer logged as refused although the kernel
  took them.** Linux changes two flags in the request while it adds the paths,
  and wren rejected the acknowledgement because it no longer matched what was
  sent.
- **A PSNP that acknowledges an LSP no longer makes wren resend it.** Wren treated every
  entry of a received PSNP as a request and sent the listed LSP back, even when the
  entry was equal to the stored copy. Against a neighbour that acknowledges each
  received LSP on a point-to-point link (ISO 10589 §7.3.15.1), the two sides resent the
  same LSPs to each other without end. PSNP entries are now classified as ISO 10589
  §7.3.15.2 says: an entry equal to the stored copy is an acknowledgement and needs
  nothing, an older one (a request carries sequence number 0) gets the stored copy, and
  a newer one is requested with a PSNP. `wren-isis` gains `Lsdb::evaluate_psnp` for
  this; unlike `evaluate_csnp` it covers no range.
- **IS-IS CSNP ranges no longer overlap.** A database described in several CSNPs had
  each fragment start at the previous one's last LSP ID, so two fragments shared it and
  the second described an LSP it did not list. Each fragment now starts right after the
  previous one ends; the ranges still cover the whole LSP ID space without a gap.
- **IS-IS kept receiving after a link went down.** When an interface goes
  down, the kernel reports `ENETDOWN` once on the `AF_PACKET` socket bound to
  it. If the receive side saw it first, the receiver task ended and the
  interface stayed deaf after the link came back, so its adjacency never
  returned. The receiver now keeps listening. It also ends with its IS-IS
  instance (on disable or reload) instead of lingering, and gives up after 100
  consecutive errors instead of spinning; a link going down never counts
  towards those.
- **`[isis]` keys no longer appear in Debug output.** The password and `auth-key` are
  `wren_config::Secret` values, printed as `"<redacted>"`; a changed key still restarts
  the protocol on reload.
- **IS-IS no longer requests purged LSPs it does not hold.** A CSNP entry for
  an unknown LSP with zero lifetime, checksum or sequence number was answered
  with a PSNP request (ISO 10589 §7.3.15.2 b) 5 says not to), which brought the
  purge back into the database.
- **OSPFv3 describes its own LSAs with their real length and checksum.** Both were
  0 in the LSA headers of Database Description packets. FRR rejects such a packet
  as malformed, so no OSPFv3 adjacency with it reached Full.
- **OSPFv2 and OSPFv3 use the MTU of the interface.** Both sent an Interface MTU
  of 1500 in every Database Description packet and rejected a neighbour that
  named more, so on a link with a larger MTU an adjacency with another
  implementation stayed in ExStart for ever, without a word in the log. The MTU
  is now read per interface and followed while the daemon runs. A neighbour with
  a larger MTU is still rejected (RFC 2328 §10.6), with one warning that names
  both MTUs.
- **A database of more than about 450 LSAs can be exchanged again.** OSPFv2 and
  OSPFv3 described the whole database in one packet and sent the requested LSAs,
  acknowledgments and retransmissions the same way. That relied on IP
  fragmentation, and a packet above 9000 bytes was cut off in wren's own receive
  buffer, so the adjacency never left Exchange. All of these are now split to fit
  the interface MTU, and the receive buffer takes the largest IP packet. The
  master of the exchange also repeats an unanswered Database Description, and the
  slave repeats its last answer instead of sending an empty one.
- **OSPFv2 chooses the master of a database exchange by Router ID on broadcast
  links.** Wren compared its Router ID with the neighbour's interface address. If
  Router IDs and addresses did not sort alike, both routers could take themselves
  for the slave and restarted the exchange thousands of times per second.
- **OSPFv2 and OSPFv3 store a flushed or re-originated LSA with its new checksum.**
  The database kept the checksum of the instance before, so Database Descriptions
  named another instance than the one wren then sent. A neighbour could request
  such an LSA again and again and restart the adjacency each time.
- **OSPFv2 and OSPFv3 keep to the DD sequence (RFC 2328 §10.6).** A repeat of the
  master's first Database Description restarted the exchange instead of getting the
  same answer again, and a stale one was taken for the next, which skipped part of
  the database. A repeated Database Description now names the current MTU, so an
  MTU lowered on both ends during an exchange no longer stops it.
- **OSPFv2 and OSPFv3 flood to neighbours that are still exchanging databases (RFC 2328
  §13.3).** An LSA that arrived while a neighbour was in Exchange or Loading was not
  sent to it, and its database stayed behind although the adjacency reached Full. Such
  LSAs are now sent and retransmitted from Exchange on, and an update from a neighbour
  that is not in Exchange yet is dropped. A neighbour whose last missing LSA arrived
  from another router no longer stays in Loading. **Upgrading:** while a router with
  Wren 0.6 or older is between two upgraded ones, a route can be missing on one of them
  after several routers started at the same time, although all neighbours are Full. It
  comes back within about 30 minutes, or with a restart of Wren on the router that lacks
  it. Upgrade neighbouring routers soon after each other.
- **OSPFv2 and OSPFv3 load a large database step by step.** All Link State Requests
  went out at once, and every packet of the answers started an SPF run. One request
  is now outstanding at a time (RFC 2328 §10.9), and SPF runs for received changes
  are at least 50 ms apart; the first one still starts at once. A request for an
  LSA that wren no longer has restarts the exchange (§10.7) instead of leaving the
  neighbour in Loading.
- **OSPFv2 and OSPFv3 repeat a Database Description only when its answer is overdue.**
  One timer repeated everything that was not answered every 5 seconds, also what had
  been sent a moment before. FRR did not get over the last Database Description of an
  exchange arriving twice at once: when all routers of a LAN started together, it
  sometimes stayed in ExChange while Wren was Full, and Wren got no routes. A Database
  Description or Link State Request is now repeated when at least 5 seconds have passed
  since it was last sent to that neighbour (RFC 2328 §10.8, §10.9).
- **`127.0.0.0/8` and `::1` are never advertised.** With `lo` among its interfaces,
  OSPFv2 used only the first address, `127.0.0.1/8`: neighbours got a route to
  `127.0.0.0/8` and none to the router's loopback address, so iBGP between
  loopbacks did not come up. RIP, RIPng, Babel and IS-IS advertised these networks
  next to the real ones, and `redistribute = ["connected"]` passed them on.
- **OSPFv3 advertises the addresses of a loopback.** It skipped `lo` for want of a
  link-local address. The addresses are now host prefixes with the LA-bit.
- **OSPFv2 and RIP advertise every subnet of an interface.** OSPFv2 knew only the
  first address of an interface. RIP and RIPng sent a second subnet to all links but
  its own, whose routers may not be in it.
- **A virtual address leaves no route to its former router behind.** Wren reads the
  addresses of an interface when a protocol starts. One that later moved to another
  router stayed advertised, as a host route that beats the subnet. A host address
  inside another subnet of its interface is no longer advertised on its own, and an
  address of a `[[vrrp]]` section not at all, unless this router owns it (priority
  255). Applies to OSPFv2, OSPFv3, RIP, RIPng, Babel, IS-IS and
  `redistribute = ["connected"]`.
- **An address with a label, such as `lo:1`, is no longer overlooked.** It counted for
  an interface of that name, not for `lo`.
- **OSPFv3 authentication works with other implementations (RFC 7166).** Wren
  computed the HMAC-SHA-256 digest with the bare key. The RFC appends the OSPFv3
  Cryptographic Protocol ID to it (§4.4) and hashes the result when it is longer than
  32 bytes (§4.5), so FRR and BIRD dropped every packet from wren and wren every
  packet from them. A Link-Local Signaling block in front of the trailer is now
  skipped instead of making the packet invalid, and a Hello or Database Description
  without the AT-bit is dropped (§4.6). BIRD treats keys of 31 to 62 bytes
  differently from the RFC; use a key of at most 30 bytes with it.
- **OSPFv2 with MD5 authentication reaches Full with FRR.** The sequence number was
  the time in seconds, so all packets of one second had the same. RFC 2328 §D.3 allows
  that, but FRR drops them as replays and the adjacency stayed in ExStart. The number
  now rises with every packet, per interface. OSPFv2 and OSPFv3 also keep the highest
  number in a file, in `$STATE_DIRECTORY` or next to the control socket, so that it
  still rises after a restart when the clock was set back.
- **An authenticated OSPF neighbour that comes back with lower sequence numbers is
  accepted again.** OSPFv2 and OSPFv3 kept the last number of a neighbour for ever and
  dropped everything below it until wren was restarted. The number now goes with the
  neighbour, after the dead interval. OSPFv3 also keeps one per packet type (RFC 7166
  §4.1), so a Hello that overtakes another packet no longer makes that one a replay.
- **OSPFv2 and OSPFv3 use external routes with a forwarding address.** Such an LSA,
  type 5 or type 7, was ignored without a log line. FRR and BIRD send them for a
  route whose next hop is on an OSPF network, and in an NSSA for every route. The
  address is now looked up in the internal routes (RFC 2328 §16.4 (3)), for a type-7
  LSA in those of its NSSA (RFC 3101 §2.5), and an LSA that yields no route because of
  it is named in the debug log. An address of the router itself yields none, also a
  virtual one or one on an interface without OSPF. When such an address moves to
  another router, or comes from there, the routes follow within a second or two.
- **OSPFv2 originates type-7 LSAs that others translate (RFC 3101 §2.3).** They asked
  for the translation to type 5 with the P-bit but named no forwarding address, so an
  FRR border router did not translate them. They now name the next hop of the route
  if it is on a network of the NSSA, or else an address of the router there, in both
  cases on an interface that is up. A border
  router leaves the P-bit clear, because it originates the type-5 LSA itself (§2.4).
- **An OSPFv2 border router translates only the type-7 LSAs it may (RFC 3101 §3.2):**
  those with the P-bit and a forwarding address that is reachable in the NSSA. It
  translated all of them.
- **Two OSPF border routers no longer keep each other busy for ever.** After every
  route computation OSPFv2 and OSPFv3 originated all summaries again, with a new
  sequence number and the same content. Another border router of the same areas took
  them for news, computed its routes and did the same. An idle pair flooded about
  three updates a second. An LSA is now originated again only when its content
  changed, or by the refresh every 30 minutes. This goes for all LSAs of the router.
- **The refresh of OSPFv3 external routes reaches the neighbours.** The new instance
  stayed in wren's own database, so the neighbours dropped the route after an hour.
- **OSPFv3 keeps refreshing its Link-LSA after a restart.** A neighbour's copy from
  before the restart replaced the current one, and the refreshes were older than it.
- **Summaries of a route end with the route** when its LSA reaches the maximum age,
  not only at the next change in the area.
- **A restart no longer leaves the old content of an LSA with the neighbours.** The first
  LSAs after a restart have the sequence number the ones before it started with. A
  neighbour kept its old copy for up to 30 minutes if the new LSA had another content,
  such as a new metric, and the lower checksum. The same happened when the checksums were
  equal, which they are for 10.0.0.0/8 and 10.0.0.0/16. OSPFv2 and OSPFv3 now replace
  such a copy as soon as the adjacency is complete.
- **OSPFv2 announces networks with the same address and different masks (RFC 2328
  appendix E).** Of 10.0.0.0/8 and 10.0.0.0/16 only one was announced, the more
  specific one, because both LSAs had the Link State ID 10.0.0.0. This concerned the
  summaries of border routers, external routes (type 5 and 7), and type-7 LSAs
  translated to type 5. The network that comes second now has a Link State ID with host
  bits set, such as 10.0.255.255. A network keeps its ID while others come and go, so
  neighbours never lose its route. An external route that a border router both
  redistributes and translates is announced once, with its own metric.
- **Summaries from before a restart are withdrawn.** If a border router came back with
  fewer networks, its neighbours used the old summaries for up to an hour and sent the
  traffic there. OSPFv2 and OSPFv3 now age out a summary, and OSPFv2 a type-7 LSA, that
  they have not originated again 10 seconds after a neighbour returned it. The 10 seconds
  start when every link has a Full neighbour or the dead interval is over. With
  `graceful-restart` they start after the grace period.
- **OSPFv2 and OSPFv3 start again after the last sequence number.** If a neighbour returned
  an LSA of ours with MaxSequenceNumber, for example a forged one, the two routers sent
  their copies to each other without end. Wren now withdraws the LSA and originates it
  again with the first number once the neighbours have acknowledged that. **Upgrading:**
  a neighbour with Wren 0.6 or older keeps the withdrawn copy and ignores the new LSA until
  it is restarted. Upgrade it as well.
- **OSPFv3 works with two interfaces on the same link.** A neighbor there tells each
  interface what the other one sent. Wren took the Link-LSA of its other interface for an
  old copy and announced it again with a higher number, without end.
- **A late acknowledgment no longer ends the withdrawal of an OSPF LSA.** The withdrawal
  has the same sequence number as the LSA. If an acknowledgment of the LSA came in after it
  and the withdrawal itself was lost, it was not repeated, and the neighbor kept the LSA
  for up to an hour. This concerned OSPFv2 and OSPFv3.
- **After a restart an OSPF border router waits for all neighbors before it withdraws old
  summaries.** One neighbor per link was enough. If a second one was slower, a summary that
  was still valid could be withdrawn and announced again.
- **An ASBR in an OSPF NSSA keeps its external routes when the first address of an
  interface is removed.** Only the addresses from the start were taken as the forwarding
  address of a type-7 LSA. Without one the border router does not translate the LSA, and
  the route was missing in all other areas. Now another address on a network of the
  interface is used.
- **OSPFv2 and OSPFv3 use parallel links to the same router.** Of several point-to-point
  links with the same cost only the first one was used. With OSPFv2, a route could also
  have the neighbor's address on another link than the one it was calculated for.
  Traffic is now spread over all of them, because `cost` applies to every interface. A
  link cannot be kept as a backup; to take it out of use, remove it from `interfaces`.
- **OSPFv2 and OSPFv3 give up the routes through a neighbor that no longer hears Wren.**
  Such a neighbor says so in its Hellos, and Wren noted it but kept announcing and using
  the link. If only one direction of a link had failed, the routes stayed for as long as
  that lasted, because the neighbor's Hellos kept the dead interval from ending. The same
  happened, for a few seconds, when a neighbor started the database exchange over. As the
  helper in a graceful restart (RFC 3623), Wren now keeps the routes over a link until the
  neighbor has restarted and is fully adjacent on it again; it used to stop at the first
  Hello. A link that was not fully adjacent before the restart is not kept.
  **Upgrading:** after a crash and quick restart of a neighbor, or a short failure of the
  link, its routes are now gone until the exchange is complete. With the default Hello
  interval of 10 seconds that took 5 to 16 seconds in our tests. With OSPFv2 a graceful
  restart of the neighbor avoids it. For OSPFv3 Wren has no helper.
- **OSPFv2 and OSPFv3 are often adjacent sooner after a restart or a short link failure.** A
  neighbor that starts the database exchange has heard Wren, but Wren ignored that until
  the neighbor's next Hello said so too (RFC 2328 §10.6), and then waited for a repetition.
  With the default timers that cost up to ten seconds.
- **OSPFv2 helps FRR through a planned graceful restart.** FRR announces one only to
  neighbors that set the O-bit (RFC 5250) in their Database Descriptions, which Wren did
  not. Wren now sets it. It reads the announcement of a restart, and acknowledges other
  opaque LSAs without keeping or forwarding them, as before. A designated router that
  restarts keeps its role meanwhile, so the routes over the LAN stay too. During the grace
  period, neither the dead interval nor BFD takes the routes through that neighbor away.
- **OSPFv2 and OSPFv3 notice a new designated router on a LAN.** Wren elected one only when
  a neighbor came up or went down, not when a neighbor that was up took or gave up the
  role, or changed its priority (RFC 2328 §10.5). It could lack the adjacency with the
  backup. If the designated router gave up its role and stayed up, all routes over the LAN
  were gone until a neighbor went down. Wren also no longer elects itself when it starts on
  a LAN that has a designated router: the first Hello it got could end its wait too early.
- **OSPFv3 routes are complete on a LAN with four or more routers.** Routers that are neither
  the designated router nor its backup had no routes through each other: they learn the
  next hop from a Link-LSA, which Wren did not pass on to them (RFC 5340 §4.5.2). Wren now
  floods it to the others on the link, and lets that of a router that is gone age out.
- **After a graceful restart, an OSPFv2 router takes its role on the LAN back.** The backup
  designated router took over from a Wren that restarted (RFC 3623 §2), and a helper that
  had no adjacency with it any more went on helping until the grace period was over. A
  repeated announcement of a restart that is over no longer starts the help again.
- **A quick or graceful restart of Wren no longer costs its only neighbor the routes for
  about five seconds.** With several neighbors that can still happen. When the neighbor returned Wren's Router-LSA from before the restart,
  Wren answered at once with one that did not have the link to it yet. The complete one
  followed within a second, was therefore ignored (RFC 2328 MinLSArrival), and came again
  only with the retransmission. OSPFv2 and OSPFv3 now wait until the exchange is complete.
- **OSPFv3 uses parallel LANs to the same router.** Of two paths of the same cost over
  different LANs, or over a LAN and a point-to-point link, one could be missing.
- **A router in several OSPF areas, none of them the backbone, uses the summaries it
  receives.** Wren called itself a border router then and ignored them, so it had no route
  to other areas. Without the backbone it is an ordinary router now (RFC 3509). As before,
  it leads no traffic between its areas. This concerned OSPFv2 and OSPFv3.
- **External routes of a router in another area work in OSPFv2 and OSPFv3.** Wren neither
  announced nor used the LSAs that lead to such a router (ASBR-summary, type 4, and
  Inter-Area-Router-LSA). The routes were missing on Wren behind any border router, and on
  any router behind Wren as the border router, also those with a forwarding address.
- **Other routers use the external routes that Wren translates from an NSSA.** A border
  router of an NSSA has to call itself an ASBR in its other areas (RFC 3101 §3.1). Wren did
  so only if it had external routes of its own, so the translated ones were in everybody's
  database and in nobody's routing table.
- **An OSPF area gets the networks of all other areas.** As a border router Wren announced
  only the backbone's own networks into another area. Networks of its other areas, and
  those that other border routers announce into the backbone, were missing there, so two
  areas could not reach each other. This concerned OSPFv2 and OSPFv3.
- **OSPFv2 and OSPFv3 remove withdrawn LSAs from the database** once all neighbours have
  acknowledged them. They stayed in memory and in `wren show ospf database` until Wren
  was restarted.
- **OSPFv2 translates one type-7 LSA per network,** the best one, when several ASBRs of
  an NSSA announce it. The translations of all of them replaced each other.
- **An interface that is missing at startup no longer stops a protocol.** RIP,
  RIPng, OSPFv2, OSPFv3, IS-IS and Babel ended for all interfaces if one of them did not
  exist, VRRP for all virtual routers, and IGMP, MLD and PIM-SM left it out for good.
  BGP did not start for any neighbour if one had a link-local address on such an
  interface (`fe80::1%wan0`). All of them now start on the others and pick the missing
  interface up when it appears. An interface that is deleted and created again is used
  again; before, all but VRRP stayed deaf on it until a restart. RIP, RIPng, OSPFv2,
  OSPFv3, IS-IS and Babel withdraw what depends on a deleted interface at once, and
  follow addresses assigned or removed later, on loopbacks as well.
- **RIP, RIPng, OSPFv2, OSPFv3, IS-IS, Babel, PIM-SM and BGP react to a link that goes
  down at once.** They kept their neighbours, and the routes through them, until a dead, hold or
  route timeout: up to three minutes. Now they drop them as soon as the interface is set down or loses its
  carrier, also during a graceful restart, and start again when it is back. A link that
  keeps going down is held back for up to 30 seconds. The network of an interface without
  a carrier is no longer advertised, passive interfaces included. BGP does this for
  neighbours that are directly connected.
- **An OSPF router that is no area border router any more withdraws its summaries.** The
  other routers kept the routes through it for up to an hour.
- **OSPFv2 and OSPFv3 withdraw what they announced for a network as its designated router,
  also if the link was down at that moment.** When the router came back and another one had
  the role, its neighbours kept the old Network-LSA for up to an hour, in OSPFv3 the LSA
  with the prefixes of the network too. No route used them. Wren now ages them out 10
  seconds after a neighbour returned them, after a restart as well.
- **RIP, RIPng, OSPF, IS-IS, BGP and multicast no longer stall on a host that creates and deletes links
  all the time**, as one with many containers does. They read the interface addresses with
  `getifaddrs(3)`, which starts again whenever something changes: with 3000 links that
  took seconds to minutes, and the protocol did nothing else meanwhile. Wren now follows
  the addresses as it follows the links, for BFD too. VRRP reads them ten times a second,
  now only those of its own interfaces, and a failed reading does not end the election.
- **Timers are on time while thousands of addresses or links change.** Wren took in all
  queued notifications of the kernel without a pause, which held up the timers of the
  protocols. With an advertisement interval of 100 ms a VRRP master could send so late that
  the backup took over for a moment, most of all on a slow machine.
- **IS-IS announces a link-local address that appears after its start.** The kernel only
  has one a second or two after the link came up. IS-IS did not look again, so its
  neighbours had no IPv6 next hop over that link until it was restarted.
- **BFD sessions come up on a host that creates and deletes links all the time.** Every
  packet was discarded as received on the wrong interface, because the list of VRFs was
  thrown away whenever a link changed while it was read.
- **`wren check` warns about a missing interface instead of refusing the file.**
- **RIP ignores a datagram with the source address 0.0.0.0.** It installed
  routes with that address as their gateway.

- **Babel works with other implementations, and its routes come back.** The
  protocol was rewritten after RFC 8966 and tested against FRR 10.7.1 and BIRD
  3.4.1:
  - IPv4 routes are announced with a Next Hop TLV (§4.6.8). Without it FRR
    ignored them, and BIRD dropped the whole packet, IPv6 routes included. On an
    interface without an IPv4 address they are announced with an IPv6 next hop
    (RFC 9229).
  - Received next hops are kept per address family. IPv6 routes were installed
    with an IPv4 next hop before, which the kernel refused again and again.
  - The feasibility distance is the metric wren advertises, not the one it
    received (§3.7.3), entries expire after three minutes, and wren sends,
    answers and forwards seqno requests (§3.8). Routes used to stay away for
    good after a neighbour had been lost for a moment.
  - Routes expire when they are no longer announced (§3.5.3).
  - Retractions work without a preceding Router-Id and for all prefixes at once
    (AE 0), and wren retracts the relayed routes it loses. A prefix that moves to
    another originator no longer leaves its old route behind.
  - Hello and IHU timeouts follow the announced intervals, and a changed link
    cost applies to the routes already learned.
  - Unknown mandatory sub-TLVs, unicast Hellos, the Router-Id flag of an Update
    and Acknowledgment Requests are handled as the RFC says.
  - Packets longer than 1500 octets are received whole, and only packets from a
    link-local address and port 6696 are accepted.
  - When `[babel]` is removed or changed by a reload, the learned routes are
    withdrawn. They used to stay in the kernel.
  - A prefix that was lost is unreachable until the neighbours have acknowledged
    the retraction, at most for 56 seconds (§3.5.4). Its packets used to follow a
    default route at once and could loop. `show routes` marks it `hold-down`. A
    route of another protocol to the same prefix is used, and nothing is
    redistributed.
  - Wren retracts everything at start (§4.6.9). After a crash its neighbours kept
    the prefixes it no longer announced for up to two minutes, and could offer it
    routes that led back through itself.
  - The tables are limited: `max-neighbors` (1024), `max-routes` (400,000) and
    `max-routes-per-neighbor` (100,000) in `[babel]`. Wren logs when a limit is
    reached. Updates of senders without Hellos are ignored. What a neighbour can
    make wren send and compute is limited as well, see the Babel chapter.

  **Upgrading from 0.6.0 or earlier:** update all routers that speak Babel in one
  maintenance window, from one end of the network to the other. Until both ends
  of a link are updated:
  - The older side does not take back the routes of a neighbour that was
    restarted, and updating is a restart. Traffic between the two fails until
    the older side is updated or restarted. This is so between two older
    routers, too.
  - On a link without an IPv4 address the older side does not learn IPv4 routes
    from the updated one, even after a restart, because it does not know RFC
    9229. IPv6 routes are not affected. To avoid it, give both ends an IPv4
    address before the first update.
  - The older side does not acknowledge retractions, so a prefix that was lost
    stays unreachable for the full 56 seconds.

## [0.6.0] — 2026-12-17

### Added

- **BGP/MPLS L3VPN control plane (VPNv4, RFC 4364).** A neighbour with
  `vpnv4 = true` negotiates AFI 1 / SAFI 128. A `[[vrf]]` with `rd`,
  `rt-export` and `vpn-export` exports its best routes of the listed protocols
  as VPN-IPv4 routes: the VRF's RD, its route targets and one label per VRF
  (`vpn-label`, or the lowest free label from 16). A VRF with `rt-import`
  imports every received VPN route that carries one of its route targets, and
  only those. The route enters the VRF's table via the advertised next hop, is
  best per RD and prefix, and leaves every VRF on withdrawal or session loss.
  Imported routes are RIB-only by default, marked `rib-only` in `show routes`
  and kept out of the Linux table, because Wren has no MPLS dataplane.
  `vpn-install = true` installs them as plain IP routes instead. The label is
  control-plane only. `show bgp vpnv4`, `show bgp vpnv4 vrf` and
  `monitor vpnv4` (label bindings and imports, for a dataplane to program)
  expose the state, and BMP mirrors VPN routes. VPNv6, an MPLS dataplane,
  RT-constraint and inter-AS options are not implemented.
  `scripts/bgp-vpnv4-smoke.sh` runs two PEs that exchange routes between VRFs.
- **EVPN multihoming control plane (RFC 7432 §8, RFC 8365 §8).** The codec now
  handles Ethernet Auto-Discovery (type 1, per-ES and per-EVI) and Ethernet
  Segment (type 4) routes, ESI types 0 to 5, the ESI Label and ES-Import
  extended communities and the RFC 8584 DF Election community. A type-2 route
  with a nonzero ESI shows it. `[[bgp.evpn.segment]]` (name, esi, mode
  `all-active` or `single-active`, vnis, interfaces) attaches the router to an
  Ethernet Segment, and `wren check` validates it. Per segment the router
  originates a type-4 route with the ES-Import Route Target, a per-ES A-D route
  with the ESI Label, and a per-EVI A-D route per VNI. `evpn advertise … interface
  <name>` gives a MAC learned on a segment interface the segment's ESI. Type-4
  routes are imported only when their ES-Import Route Target matches a local
  segment. The DF is elected per segment and VNI with the modulus rule, and
  remote MACs behind a segment are aliased to every PE with a per-EVI A-D route.
  A per-ES A-D withdrawal moves them all at once (mass withdrawal).
  `show bgp evpn es` and new `monitor evpn` line kinds (`es`, `df`, `ad`,
  `alias`, `mac-es`) expose the state. Existing lines are unchanged, and for a
  multihomed MAC they name the PE to forward to. Control plane only: DF
  blocking and split-horizon filtering are the forwarding plane's job. There is
  no DF wait timer, only the modulus algorithm, and the ESI label is always 0
  (VXLAN local bias). `scripts/bgp-evpn-multihoming-smoke.sh` runs two PEs on
  one segment and a remote PE.

### Changed

- Contributions now use the Developer Certificate of Origin (DCO) instead of
  an optional sign-off: sign off each commit with `git commit -s`. A `DCO`
  check verifies sign-offs on pull requests.
- **BGP redistribution follows only the BGP instance's own table.** A route in
  another VRF's table used to be redistributed into the instance's unicast
  advertisements as if it were its own, leaking it out of the VRF. VRF routes
  now reach BGP only through VPNv4 export (`vpn-export`). A configuration that
  relied on the leak no longer advertises those routes.

### Fixed

- **A two-node member no longer drops its VIPs for one late agent report.**
  This corrects the 0.5.0 entry below that says that in two-node mode "the
  election refuses an ineligible request and zeroes the deadline, so the VIPs
  go on the next tick there". That behaviour turned one agent report over
  100 ms old into a VIP withdrawal on the next 25 ms poll, and the next fresh
  report took the VIPs back: a short VIP outage each time. A member whose
  agent tick runs late under CPU load did this every few seconds. Measured on a
  CPU-saturated 1-vCPU member: 35 withdrawals and 3 needless takeovers in
  5 minutes idle; none with 2 vCPUs. An ineligible request is still not
  renewed, but the lease already granted now runs out as granted, at most
  230 ms, as in witness mode. A stall that outlasts the lease still releases
  the VIPs, and a peer that wins a collision still fences the owner at once.
  The standby's takeover is unchanged: it still waits its peer timeout, at
  least four leases, from the owner's last active heartbeat, so the kept lease
  always ends before the standby may take over.

## [0.5.0] — 2026-11-24

This is the state shipped in Sentinel 1.0.0: the tag `sentinel-v1.0.0` names
the same commit. It is a minor release because HA behaviour changed — the
lease alone decides who holds the VIPs, a takeover announces sooner, a
preemption waits for the takeover it follows, and a WireGuard successor's
clock is stepped by a separate helper — and because eBGP now defaults to
RFC 8212 deny.

### Breaking and behaviour changes

- **BREAKING: an eBGP peer with no policy now exchanges nothing, by default.**
  RFC 8212's default-deny has been in Wren since 0.4.0, but as `[bgp]
  ebgp-require-policy = true` — off unless asked for, which is the one setting
  everybody who needs it has never heard of. It is now the default, as the RFC
  has required since 2017: an eBGP neighbour with no `import` policy accepts no
  routes, and one with no `export` policy advertises none. iBGP and
  confederation sessions are untouched — the RFC is about external peers.

  Two things follow that will surprise an existing configuration. **Upgrading a
  policy-less eBGP config silences it**: the session still establishes, and no
  routes cross it. And **a locally-originated route is no longer exempt** — the
  `network` statements, redistribution, aggregates and `default-originate` of a
  speaker with no export policy stay home too. The old implementation gated
  transit routes and let a speaker's own out, which is precisely the leak the
  RFC exists to stop: "Routes SHALL NOT be added to an Adj-RIB-Out associated
  with an EBGP peer if no explicit Export Policy has been applied" draws no such
  line.

  Nothing is silent about it. The session logs, once, at establishment, which
  directions are denied and how to change it; `show bgp neighbors` grows a
  `policy-denied <n>` count of what was discarded on receipt, and the same
  number is exported as `wren_bgp_policy_denied_received_total`. An
  Established-but-empty peer now says why in three places, rather than looking
  identical to a broken one.

  To keep permit-all where you mean it: `require-policy = false` on a single
  `[[bgp.neighbor]]` — the route server or lab peer that really is meant to
  exchange everything — or `[bgp] ebgp-require-policy = false` for a whole
  speaker at once. The per-neighbour key wins over the global one, so one
  session can opt out while the rest of the router keeps the protection, and one
  can be re-armed on a speaker that has opted out globally.
- **The lease, not a second look at the agent, decides whether a member holds
  its VIPs.** A new owner no longer drops its VIPs for up to one lease right
  after a takeover because one agent report arrived late during a witness
  exchange. A wedged or ineligible agent now keeps the VIPs until the lease
  it last renewed ends: at most the 100 ms freshness bound plus one 250 ms
  lease, and the release follows on the next poll after the exchange in
  flight (about 0.45 s after the agent stops). Its stale or ineligible reports stop the renewals, and its data
  plane is already fenced: by process exit, by ineligibility, or (for a
  wedged agent) by the kernel deadline it no longer extends. In two-node mode
  the election refuses an ineligible request and zeroes the deadline, so the
  VIPs go on the next tick there; the second agent check after the exchange
  is gone in both modes.
- **A preemption no longer interrupts the takeover it follows.** In witness
  mode a higher-priority member could preempt a new owner as soon as it held
  that owner's snapshot. After the owner's Wren crashed, its restarted
  coordinator took the pair back 3 to 4 s after the fault, as soon as its
  agent held the successor's snapshot. A WireGuard takeover still waiting for
  a handshake retry then lost the pair before it forwarded: two handovers
  for one fault (3.95 s of outage). The witness
  now honours a preemption only once the owner has held its authority for
  10 s (`PREEMPT_HOLD_MS`). Failover is unchanged; only the return of a
  preempting member waits.
- **The first announcement after a takeover no longer waits for the next
  witness exchange.** The new owner sends its gratuitous ARP and neighbour
  advertisements as soon as its agent acknowledges forwarding the new term,
  while its lease for that term is still running. The exchange it used to
  wait for is the slowest of a takeover (the witness records the
  acknowledgement durably), so a takeover reaches clients 50 to 70 ms sooner
  in witness mode. Holding and releasing the VIPs are decided as before. The
  WireGuard promote still starts before that first announcement.
- **A WireGuard successor's wall clock is stepped up to its predecessor's by a
  new helper, `wren-ha-clock-step`.** Both members share one WireGuard
  identity, and a member whose clock lagged (a resumed VM, 8.9 s behind in the
  measured case) had its promotion handshake dropped as a replay. The helper
  is a separate `wren-daemon` binary, socket-activated on
  `/run/velstra-ha-clock.sock` and long-running; Wren holds no clock
  privilege, connects at promotion, waits at most 2 s and promotes whatever
  the answer. The helper reads the agent's replicated reading from
  `/run/velstra/ha-clock/peer.json` and steps only forward, not for a lag
  under 100 ms, at most 60 s when both clocks claim NTP synchronisation and
  10 min otherwise, never on a reading older than 5 s, and at most 10 min in
  total per boot. Each decision is recorded in `/run/velstra/ha/clock.json`.
- **The lease witness is stricter.** A lone survivor may claim the lease after
  peer silence only within an established cluster (authority term above 0),
  never open a new one; the witness serves only its configured members; and it
  authenticates with a derived key instead of the admin secret.
- **A reload completes when only learned routes are refused, and is
  acknowledged only once converged.** See *Routing* below; the reload states
  are now `converged`, `degraded` and `pending`.
- **`wren_ospfv3::spf::SpfRoute::to_route` returns `Option<Route>`** (see the
  OSPFv3 fix below), a source change for code embedding the crate.

### HA

- **Witnessless two-node HA coordination**, alongside the witness mode, with VRRP
  guard tests.
- **HA coordinates with durable witness leases**: exact warm and cold grant
  claims are persisted before ownership is acknowledged, the lease and
  I/O-timeout budget are recorded in the witness state, data VPNs are
  reconstructed, reloads and bootstrap retries stay bound to the correct actor
  and agent, and a failed start clock no longer yields a lease without end.
- `show vrrp` reports standby readiness. Bounded WireGuard promotion failures
  are reported without exposing private configuration.
- **Logging no longer blocks the daemon.** Log lines were written straight to
  stdout, a pipe to journald under systemd. When journald stopped reading
  (synchronous console forwarding, disk pressure, rate limiting) every task
  that logged blocked on the stdout lock — the HA lease coordinator included,
  so its 25 ms renewals stalled past the 250 ms witness lease and the pair
  failed over with no fault. Lines now go through a bounded queue (4096 lines)
  drained by a dedicated writer thread; while the output is blocked new lines
  are dropped instead of waited for, counted in the new metric
  `wren_log_lines_dropped_total`, and reported on the log as soon as it
  drains. A daemon exit waits up to 500 ms for the queued lines. The queue
  size can be set with `WREN_LOG_QUEUE_LINES` (1–65536).
- **VRRP:** elections recover when interface addresses change, a master
  refreshes its VIP neighbour announcements, and virtual addresses stay on
  usable declared links.
- **VRRP can hold the virtual address on a link other than the one it elects
  on.** `address-interface` on a `[[vrrp]]` separates the two: advertisements
  stay on the link that is guaranteed to be up between the pair, while the
  address is installed on the link that serves it. The gratuitous ARP and the
  unsolicited neighbour advertisement go out there too, with *that* link's MAC —
  a host on the served segment has to learn the address against a MAC it can
  actually send to. Without this, a firewall with a dozen tagged segments needed
  a virtual router and a VRID per segment to answer one question, "who is
  master", that has the same answer on all of them. An `address-interface` that
  does not exist at start-up warns and falls back to the advertisement link
  rather than refusing to start.

### Routing

- **A route the kernel refuses no longer holds every routing reload open.** A
  reload completed only when every prefix was in the kernel, so one refused
  learned route (any protocol) kept each new generation `pending`: `wren
  reload` timed out after 30 s, deferred protocol reconfiguration never ran,
  and every Sentinel commit failed while it lasted. A reconciliation pass that
  completes with only learned routes refused now settles as `degraded` — the
  configuration is applied, the refused routes are retried every reconcile
  tick — and `wren reload` succeeds. A refused configured static route still
  keeps the generation `pending`, as the operator's own change is not in the
  kernel. Receipts and `show reload` name each refused route on a
  `failed-route <table> <prefix> <protocol>` line (at most 16, the rest
  counted), including the receipt a timed-out reload prints.
- **Owned FIB state is reconciled** with exact route identities, failed kernel
  updates are recovered, a reload is acknowledged only once it has converged,
  static imports are enforced and exactly the owned routes are withdrawn, and
  the kernel's IPv6 default metric (0 read back as 1024) is recognised on
  readback.
- **OSPF's Router-LSA flags are in the byte RFC 2328 A.4.2 names.** The V/E/B
  bits were written to byte 1, and read back from it, so wren agreed with
  itself while telling every other implementation it was neither an ABR nor an
  ASBR — FRR kept its AS-external LSAs and installed none of them. The
  Router-LSA is re-originated when the ASBR status changes, and `show ip ospf
  database` prints the flags by name. OSPFv3 was already correct.
- **Three OSPF faults only another implementation found:** an LSA was flooded
  without its length and checksum stamped, a neighbour was identified by the
  wrong field for the interface type (RFC 2328 §10), and removing a route
  deleted the link's own connected route with it.
- **OSPFv3 redistribution follows a reload.** `[ospf3] redistribute_static`
  advertised the static routes configured when the engine started and nothing
  else: a reload that removed one left its AS-external LSA in every
  neighbour's database (and the route in their FIBs), and one that added a
  static was never advertised. OSPFv3 now takes the central router's
  redistribution feed, as OSPFv2 and the other IGPs do, and originates or
  flushes (MaxAge) the external LSA as the static comes and goes, without
  restarting the engine or its adjacencies.
- **OSPFv3 no longer installs routes for directly attached prefixes.** A
  prefix on a link the router sits on (two routers on one shared /64, or the
  router's own) came out of the SPF with no next hop and was handed to the
  kernel as a route with neither a gateway nor an interface. Netlink refused
  it ("route nexthop has neither gateway nor interface"), the router retried it
  forever, and every routing reload stayed pending. Such prefixes are now left
  out, as OSPFv2 and IS-IS already did — the kernel's connected route covers
  them — and a link-local next hop whose interface cannot be named is dropped
  rather than installed unpinned. `wren_ospfv3::spf::SpfRoute::to_route` now
  returns `Option<Route>`.
- **OSPFv2/v3 withdraw their own LSAs on a normal shutdown.** Configuration
  restarts now flood MaxAge instances at the original link, area and AS scopes,
  then accept acknowledgments and retry within a bounded shutdown window.
  Removing a redistributed static route no longer leaves a stale route on
  neighbours until MaxAge. Reaching Full also refloods fresh external LSAs so
  rapid withdrawal/re-addition converges after database exchange. Cached own
  external LSAs that are no longer desired are purged when received after a
  restart, including graceful restarts. OSPFv3 clears requests for reclaimed
  self-originated LSAs so synchronization does not stall in Loading. Foreign
  advertisements remain untouched; an enabled
  OSPFv2 graceful restart keeps its existing Grace-LSA behavior.
- **OSPF ignores a Hello from off its own subnet (RFC 2328 §8.2).** A router
  with two subnets on one LAN runs an OSPF interface per address and sends a
  Hello from each, both with its Router ID. The one from the other subnet was
  let in: it sat in Init as a second neighbour entry, and it took part in the
  DR election under the same Router ID. Whichever entry the election read
  first decided the DR *address* our Router-LSA named on its transit link —
  and when that was the address on the other subnet, no Network-LSA matched
  it, the SPF tree ended at this router, and not one route was computed while
  every database was in perfect agreement. Against FRR that was one restart
  in two. On broadcast and NBMA links a packet whose source is not on the
  interface's network is now dropped at the door, as the RFC says; the
  comparison is not made on point-to-point links.
- **OSPF no longer asks the kernel for a route with no next hop.** The SPF
  hands back the segment this router sits on (and any destination whose
  gateway it could not resolve) with an empty gateway set, and the runner
  passed that on as an on-link route with no interface. The netlink backend
  wrote it with interface index 0, the kernel answered `No such device`, and
  the router retried it every reconcile tick for as long as the adjacency
  lasted — `FIB install failed; queued for retry` every fifteen seconds on
  every OSPF box. Such a prefix stays off the announced set: the kernel's own
  connected route already covers the segment, and a route without a next hop
  is not a route. Each SPF run now also logs, at info, how many routers the
  tree reached and how many routes came out of it; the routes themselves are
  at debug.
- **BGP:** the IPv4-unicast multiprotocol capability is advertised (the IPv6
  entry alone made a peer find no IPv4 in the set), and a configured network
  list too large for one UPDATE (about 815 IPv4 /32s) is split across as few
  UPDATEs with identical attributes as the 4096-octet limit allows instead of
  resetting the session.
- **IS-IS:** the LSP IS Type has its own codec; it used the Hello Circuit Type
  numbering, so every Level-2 LSP carried an unused value and a neighbour's 3
  decoded as L1L2.
- **A type-3 IMET route's SRv6 SID reaches the EVPN monitor stream.** The flood
  lines were `+ evpn vni <vni> flood <vtep>` with no room for a service SID, so a
  consumer on an SRv6 data plane learned *who* to flood to and had nothing to
  flood *at*: the VTEP address identifies the advertiser, and an SRv6 datapath
  cannot encapsulate toward it. The line is now
  `+ evpn vni <vni> flood <vtep> [srv6 <sid>]`, and `EviTable` keeps each flood
  peer's advertised `End.DT2M` SID alongside it.

  The SID is deliberately a different one from the `End.DT2U` SID a type-2 route
  carries: RFC 9252 binds a SID to exactly one behaviour, so a BUM copy sent to
  the unicast SID is bridged to a single MAC on arrival and every other workload
  on the segment misses it.

  Re-advertisement with a *changed* SID now counts as a forwarding change too. It
  did not before — membership alone decided — so a peer that moved its locator, or
  moved between SRv6 and VXLAN, kept being flooded to a SID it no longer
  terminates.
- **Blackhole static routes and administrative distance.** `blackhole = true` on
  a `[[static]]` discards what matches instead of forwarding it — the standard
  way to null-route a prefix, and what makes a BGP summary stick without also
  announcing the more specifics inside it. It takes no `via`/`dev`, and saying
  both is refused rather than silently resolved. `distance` ranks two routes to
  the same prefix in the usual convention where lower wins, which is how a
  floating static sits behind a learned route and takes over only when that goes
  away.
- **A filter can send a route somewhere else.** `set-next-hop <address>` on a
  `[[filter.rule]]`. Route maps could already change a route's metric,
  preference and communities — everything about how it is *chosen* — but not
  where it is forwarded, which is the one an operator reaches for when a path
  has to move without the routing changing underneath it. It replaces the
  route's whole next-hop set: a multipath route sent via one named gateway has
  one next hop by definition. Giving a next hop to a route that had none stops
  it discarding, which is documented rather than refused.
- **`wren check` — resolve a configuration without starting anything.** Parse,
  compile the filters, resolve the import/export attachments and the VRF
  route-maps, build the static routes and the BGP neighbour set, print a summary,
  exit. It is the same work a `SIGHUP` reload does before it commits, so a file
  that passes is one the running daemon would accept — and because nothing is
  started, no socket is opened and the kernel is not touched, it is safe to run
  on a box that is already routing. A file that fails names what is wrong and
  exits non-zero. `--config` became a global argument so `wren check -c f.toml`
  works as well as `wren -c f.toml check`.
- Export writes are bounded, monitor and reload lifecycles are cleaned up, and
  raw socket registration follows the updated Tokio safety contract.

### Security fixes

- **BGP receive-side validation.** ORIGIN and AS_PATH are required on an
  UPDATE carrying only MP_REACH (the check never ran for IPv6, EVPN, FlowSpec,
  SR-Policy or Link-State); an unrecognised (AFI, SAFI) is refused instead of
  decoded as IPv4; the MP_REACH next-hop length is checked per family; AS 0
  and a zero BGP Identifier in OPEN are rejected; the 4096-octet message
  ceiling is imposed. An UPDATE whose AS path already holds our own AS is
  dropped (RFC 4271 §9.1.2).
- **BFD's authentication replay window survives the sequence wrap.** After one
  wrap every authenticated packet was rejected for ever, tearing the session
  down; serial-number arithmetic is used now, and the A-bit length floor of
  RFC 5880 §6.8.6 is enforced.
- Encoders clamp an out-of-range prefix length from decoded input instead of
  slicing out of bounds.
- The lease witness admits only its configured members and no longer
  authenticates with the admin secret (see above). The clock-step helper keeps
  the clock privilege out of Wren, which parses untrusted BGP, OSPF and IS-IS:
  a compromised Wren can trigger a decision on the agent's reading, but can
  neither supply the reading nor exceed the per-boot budget.

### Documentation

- The operator handbook is rewritten around tested routing scenarios, with
  Mermaid diagrams of how Wren fits, route selection, the import and export
  filters, and protocol state machines and sequences; the README gained an
  architecture diagram and a tighter quickstart and was shortened to link
  focused setup guides; Wren branding.
- The reference documents `blackhole` and `distance`, `set-next-hop` and
  VRRP's `address-interface`; the roadmap and README say what shipped.

### CI and release tooling

- crates.io release workflow: opt-in single-operator approval mode
  (`RELEASE_SINGLE_OPERATOR`); the two-person rule stays the default.
- CI enforces workspace formatting, runs the kernel route tests in isolation,
  and loads (and if needed installs) the `veth`, `dummy` and `vrf` modules the
  rootless smokes create; `actions/checkout` moved to v7.
- `scripts/bgp-aggregate-smoke.sh` tested nothing in two of its three phases:
  the aggregate block was written above `ebgp-require-policy`, and a
  `[[bgp.aggregate]]` header swallows every key after it. The key now precedes
  the block.
- `crates-release.yml` qualifies the standalone `wren-core` crate and publishes
  it only on an independently approved manual dispatch.
- Dependency updates: anyhow, clap, libc, serde, Tokio (1.54.1), toml (1.2)
  and base64 (0.23.1).

## [0.4.0] — 2026-08-01

A large release: EVPN grows a layer-3 half, IS-IS learns to authenticate, and a
standing audit of the link-state and BGP paths is closed out. Almost everything
under **Fixed** is a conformance bug found by reading the RFCs against the code
rather than by a failing test — the kind that only shows up against another
vendor's implementation, at three in the morning.

### Added

- **EVPN inter-subnet routing (RFC 9136 / 9135).** A tenant is no longer one
  broadcast domain: `[[evpn.ip_vrf]]` declares an IP-VRF, its subnets are
  originated as **type-5 IP Prefix** routes, and received type-5 routes are
  imported into that VRF's table. The **Router's MAC** extended community
  (RFC 9135) rides along, which is what lets a symmetric-IRB peer rewrite the
  inner destination MAC without an ARP for a host it will never see. Tenant
  prefixes are streamed to a forwarding data plane over the monitor API, so the
  anycast gateway is programmed from the routes rather than from a second copy
  of the configuration.
- **MAC Mobility, honoured rather than parsed (RFC 7432 §7.7).** A MAC that
  moves is accepted on sequence number, and a **sticky** MAC refuses to move at
  all — which is the whole point of marking one sticky.
- **IS-IS authentication, three ways.** Cleartext (ISO 10589 §9.8), **HMAC-MD5**
  (RFC 5304) and **HMAC-SHA-256** (RFC 5310). The two cryptographic modes differ
  in a way that is easy to get wrong and impossible to notice against yourself:
  RFC 5304 zeroes the digest field before computing, RFC 5310 fills it with the
  Apad constant. Both go through a single `encode_pdu` choke point, so a PDU
  type cannot be authenticated on one path and not on another. MD5 and
  HMAC-SHA-256 moved into `wren-core` rather than being carried per-protocol.
- **OSPFv3 authentication with an RFC 7166 HMAC trailer**, replacing the
  assumption that IPsec is there.
- **IS-IS three-way handshake on point-to-point links (RFC 5303).** Without it
  an adjacency can come up in one direction only, and the SPF then routes into
  a link that cannot answer.
- **BGP FlowSpec rules streamed to a forwarding data plane**, so a filter
  learned from a peer can be enforced by something other than wren.
- **Unknown transitive attributes are propagated with the Partial bit
  (RFC 7606 §8)** instead of being dropped, which is what lets a feature wren
  does not implement survive a hop through it.

### Fixed

- **Self-originated link state is refreshed and re-aged.** OSPF LSAs and IS-IS
  LSPs were originated once and then left; a neighbour that keeps its own timers
  correctly would age them out and remove the route, roughly half an hour after
  everything looked fine. IS-IS pseudonode LSPs had the same gap.
- **Flooding and database exchange, brought to the letter of RFC 2328** (v2 and
  v3): MinLSArrival on received LSAs (§13 step 5a), received-LSA checksum
  verification (§13 step 1), implied acknowledgments and send-back in the flood
  decision (§13.7-8), link-state **retransmission lists** (§13.5), resync on a
  Database Description sequence mismatch (§10.6), and the DD MTU check. Each of
  these is a way for two routers to disagree about the database and never
  converge.
- **ECMP is preserved across equal-cost transit networks (§16.1)**, and a
  prefix length is derived from a mask's **leading run** rather than by counting
  its bits — `255.255.0.255` is not a /24.
- **IS-IS: DIS re-election when an up neighbour's priority changes** (§8.4.5),
  **CSNPs fragmented to the link MTU** (§9.10), a maximum-metric link excluded
  from the SPF (RFC 5305 §3), zero-lifetime purge LSPs accepted without checksum
  verification, and a hold-time overflow.
- **BGP error handling per RFC 7606**, completed: attribute-length, duplicate
  and flags checks; wrong-length aggregate/originator attributes rejected;
  a malformed aggregate **discarded** rather than triggering a withdraw; the
  eBGP LOCAL_PREF filter and deterministic MED; and an unexpected message
  in-state treated as an FSM error (RFC 4271 §6.5).
- **The central BGP task can no longer be blocked by one slow peer.** A full
  send queue used to stall the task that feeds every other session — a
  self-inflicted denial of service that gets worse the more peers you have.
  A peer that will not drain is torn down instead.
- **ORIGINATOR_ID is used in the best-path tie-break**, and the ADD-PATH
  send-id table is bounded.
- **The authenticated BGP listener stays dual-stack**, so TCP-MD5/AO does not
  quietly cost you IPv6 sessions.
- **Multicast:** PIM Register checksums cover only the first 8 octets, the MFC
  incoming interface is programmed from the RPF result rather than from where
  the packet happened to arrive, IGMP/MLD carry the Router Alert option, and
  SSM sources are withdrawn on leave.
- **Bounded allocation** on the paths an attacker chooses the length of: OSPF
  LSU/Link-LSA decode, IGMP reports, and the RTR ROA set. AS 0 is rejected in
  an AS_PATH, and OSPF MD5 verification is constant-time.
- **Route deletion wildcards protocol and scope**, so a route wren did not
  install exactly the way it expects is still removed.

### Documentation

- EVPN is documented in the handbook.

## [0.3.1] — 2026-07-11

A bug-fix release: graceful shutdown now runs under an init system, not only on
an interactive Ctrl-C.

### Fixed

- **Graceful shutdown on `SIGTERM`, not just `SIGINT`.** The shutdown path — the
  protocol goodbyes (M10) and VRRP relinquishing mastership + releasing its
  virtual IP — previously fired only on `SIGINT`. `systemctl stop` (and container
  runtimes) send `SIGTERM`, which that path never caught, so the daemon was
  hard-killed and none of it ran. It now shuts down cleanly on either signal: a
  VRRP master stopped via systemd hands its virtual IP to the backup in about a
  second (a priority-0 advertisement) instead of waiting out the master-down
  timeout.

## [0.3.0] — 2026-07-07

Per-neighbour BGP session control, IPv6 BGP authentication, live configuration
reload, and **PIM-SM** sparse-mode multicast routing. A feature release with no
breaking API changes; every slice ships with unit tests and, where it touches the
wire, a rootless `unshare -Urn` smoke.

### BGP

- **Per-neighbour session options** — `local-as`, `update-source`,
  `ebgp-multihop`, `description`, `shutdown` and `hold-time`, configured per peer.
- **TCP-AO / TCP-MD5 over IPv6 transport** — the authenticated-session support
  that previously covered only IPv4 BGP now applies to IPv6 peers too (closing the
  0.2.0 deferred item).
- **Live neighbour hot-reload** — `SIGHUP` adds, removes and reconfigures BGP
  neighbours on a running daemon, without dropping the sessions that did not change.

### OSPF

- **OSPFv3 link-local next-hop fix** — pin the outgoing interface when the next hop
  is a link-local address, so IPv6 SPF routes install into the kernel FIB correctly
  on multi-interface routers.

### Multicast

- **PIM-SM sparse mode** (RFC 7761, static RP) — a new dependency-free
  **`wren-pim`** crate (wire codec, neighbour/Hello table and the `(*,G)`/`(S,G)`
  shared-/source-tree state machine) plus a daemon runner over a raw IP-protocol-103
  socket that programs the kernel multicast forwarding cache (`MRT_*`). Consumes the
  IGMP membership feed, delivering real inter-router multicast forwarding.

### Platform

- **Full-configuration `SIGHUP` hot-reload** — reload the whole running
  configuration live, starting with static routes and BGP neighbours, without
  restarting the daemon.
- **Fuzz targets** — libFuzzer targets for the newer wire parsers, run out of the
  standalone `fuzz/` cargo-fuzz workspace (E7).

## [0.2.0] — 2026-07-05

A broad Track-A expansion: BGP gains four new address families and route-leak
protection, **multicast** arrives (IGMP + MLD), and OSPF learns **graceful
restart**. Every slice ships with a rootless `unshare -Urn` smoke and unit tests.

### BGP

- **FlowSpec** (RFC 8955) — Flow Specification NLRI (AFI 1/2, SAFI 133) with a
  per-peer FlowSpec RIB, capability negotiation, `[bgp.flowspec]` rule
  origination (discard / rate-limit / mark), and `show bgp flowspec`.
- **SR Policy over BGP** (RFC 9256, SAFI 73) — the SR-Policy candidate model and
  wire codec (SAFI-73 NLRI + Tunnel Encapsulation attribute, RFC 9012, reusing
  the SRv6 SID structures), an SR-Policy RIB with best-candidate selection per
  `(colour, endpoint)`, and `show bgp sr-policy`.
- **BGP-LS** (RFC 7752, SAFI 71) — Link-State NLRI + BGP-LS Attribute codec
  (Node / Link / Prefix objects, loss-free TLVs incl. the SR TLVs), a Link-State
  RIB, static `[[bgp.link-state]]` origination, and `show bgp link-state`.
- **Routing security** — **eBGP default-deny** (RFC 8212, `ebgp-require-policy`)
  and **BGP roles + Only-To-Customer** (RFC 9234): role capability negotiation
  (Role Mismatch on conflict) and OTC ingress/egress procedures that stop
  provider→peer route leaks.

### Multicast (new)

- A new dependency-free **`wren-igmp`** crate speaking both families:
  **IGMPv3** (RFC 3376) over IPv4 and **MLDv2** (RFC 3810) over ICMPv6, sharing
  one address-generic §6 membership state machine and an **RFC 4605** upstream
  proxy.
- Daemon **querier runners** (raw IGMP / ICMPv6 sockets), a `[multicast]` config
  with per-family toggles, **querier election** (lowest-address wins) and §6.4
  **Last-Member-Query** fast-leave.

### OSPF

- **Graceful restart** (RFC 3623) — the opaque-LSA (RFC 5250) infrastructure, the
  **Grace-LSA** codec, **helper** mode (holds a neighbour's adjacency through its
  restart) and the **restarting** side (originate Grace-LSAs, preserve the FIB
  across the restart).
- **Cryptographic anti-replay** (RFC 2328 Appendix D) — reject replayed MD5
  packets whose sequence number regressed.
- **Passive interfaces** — advertise a subnet without forming adjacencies on it.

### BFD & IGP polish

- **BFD Echo over IPv6** (RFC 5880 §6.4), alongside the existing IPv4 echo.
- **IS-IS L1↔L2 route leaking** (RFC 5302 up/down bit).
- **RIP** and **Babel** register neighbours with the BFD engine for sub-second
  failure detection.

### Deferred

- The eBPF/XDP data-plane consumers of FlowSpec and SR Policy (flow
  classification / dataplane steering) — the BGP signalling is complete, the
  enforcement lives in the fabric data plane. Live IGP→BGP-LS export, TCP-AO/MD5
  for IPv6 transport, and gNMI/hot-reload remain on the roadmap.

## [0.1.0] — 2026-06-30

A large step up from the first release: BGP grows into a full-featured
implementation, **BFD** lands across every IGP, **VRFs** arrive, and the daemon
gains monitoring and a much wider operational surface. The data model now keys the
RIB and forwarding plane by `(table, prefix)`, the foundation for VRFs.

### BGP

- **MP-BGP for IPv6 unicast** (RFC 4760) end to end, with **link-local next hops**
  (RFC 2545) and route propagation (transit) between peers.
- **Extended Next Hop / IPv4-over-IPv6** (RFC 5549 / RFC 8950) and **fully
  unnumbered** sessions over IPv6 transport.
- **Route reflection** (RFC 4456) and **confederations** with `AS_CONFED_SEQUENCE`
  / `AS_CONFED_SET` path segments (RFC 5065).
- **Connection-collision detection** (RFC 4271 §6.8), **route refresh** (RFC 2918)
  and a **graceful-restart** helper (RFC 4724).
- **ADD-PATH** — multiple paths per destination (RFC 7911) — and **ECMP** install.
- **Address aggregation** (RFC 4271 §9.2.2.2), per-neighbour **default-originate**
  and a per-neighbour **maximum-prefix** limit (RFC 4486).
- Per-neighbour **inbound and outbound route filters**.
- Authentication: **TTL security / GTSM** (RFC 5082), **TCP-MD5** (RFC 2385) and
  **TCP-AO** (RFC 5925).
- **RPKI route-origin validation** (RFC 6811) fed by a live **RPKI-to-Router**
  (RTR) ROA feed (RFC 8210).
- **BMP** — stream BGP state to a monitoring station (RFC 7854).

### OSPF

- **Stub** and **totally-stubby** areas, **NSSA** and **totally-NSSA** areas with
  type-7 LSAs (RFC 2328 §3.6, RFC 3101), including injecting a type-7 default.
- Packet **authentication** — simple password and MD5 (RFC 2328 Appendix D).
- First live OSPFv3 verification.

### BFD (new)

- **Bidirectional Forwarding Detection** (RFC 5880 / RFC 5881) — single-hop
  asynchronous, **dual-stack** (IPv4 and IPv6), for sub-second failure detection.
- Drives **BGP, OSPFv2, OSPFv3 and IS-IS** adjacency teardown on a path failure
  (RFC 5882), far faster than the protocols' own timers.
- **Authentication** — Simple Password and Keyed/Meticulous MD5 & SHA-1 (RFC 5880
  §6.7), with **per-session keys** (e.g. a distinct password per BGP neighbour).

### VRFs (new)

- Named, isolated **routing tables**: the RIB and forwarding plane are keyed by
  `(table, prefix)`, so the same prefix can exist in several VRFs at once.
- `[[vrf]]` blocks with a **Route Distinguisher** (RFC 4364) identity and per-VRF
  **import/export route-maps**.
- **Static routes per VRF**, installed into the VRF's kernel table (rtnetlink
  `RTA_TABLE`), with per-table startup reconciliation; `wren show vrf`.

### Platform & operations

- **Cargo features** — each protocol can be compiled in or out for a slim build;
  BGP and the core are the always-on floor.
- **Prometheus metrics** over the existing control socket (`wren show metrics`).
- A wider operational surface: `show rip` / `show ripng`, `show ospf3`,
  `show babel [neighbors|routes]`, and `show ospf` / `show isis` **database**.

## [0.0.1] — 2026-06-28

The first public release. Wren is a small, RFC-correct routing daemon in Rust —
the job of BIRD/FRR, rebuilt with a dependency-free, embeddable core.

### Routing protocols

- **Static** routes and **connected** (direct) networks, tracked in the RIB and
  redistributable.
- **RIPv2** (RFC 2453) and **RIPng** (RFC 2080) over a shared distance-vector
  engine.
- **OSPFv2** (RFC 2328) — point-to-point and broadcast links, multi-area via an
  ABR, AS-external via an ASBR.
- **OSPFv3** (RFC 5340) — OSPF for IPv6, end to end.
- **IS-IS** (ISO/IEC 10589 + RFC 1195) — dual-stack wide metrics, L1/L2, the
  adjacency FSM, DIS election and SPF, over an `AF_PACKET` layer-2 runner.
- **BGP-4** (RFC 4271) — eBGP/iBGP over TCP 179, with **4-octet ASNs** (RFC 6793),
  **communities** (RFC 1997) and **large communities** (RFC 8092).
- **Babel** (RFC 8966) — loop-avoiding distance-vector over IPv6.

### Platform & policy

- **Netlink FIB backend** (Linux rtnetlink) with **ECMP / multipath** and
  startup route reconciliation.
- **Route filters** (BIRD-style import/export policy) with prefix patterns,
  protocol/metric matches, and metric/preference/community rewrites.
- **RIB-based redistribution** into every protocol, with optional per-protocol
  export filters.
- **Management interface**: a Unix control socket answering `wren show routes`,
  `show bgp [routes|neighbors]`, `show ospf [neighbors|interfaces]` and
  `show isis [neighbors|interfaces]`.

### Project

- **Open-core licensing**: the dependency-free `wren-core` is **Apache-2.0**
  (embeddable anywhere); the daemon and every other crate are
  **GPL-2.0-or-later** (like BIRD).
- An **mdBook handbook** under `docs/`, and rootless two-router convergence
  **smoke scripts** under `scripts/` (each runs in a throwaway `unshare -Urn`
  network namespace).

[0.3.0]: https://github.com/velstra/wren/releases/tag/v0.3.0
[0.2.0]: https://github.com/velstra/wren/releases/tag/v0.2.0
[0.1.0]: https://github.com/velstra/wren/releases/tag/v0.1.0
[0.0.1]: https://github.com/velstra/wren/releases/tag/v0.0.1

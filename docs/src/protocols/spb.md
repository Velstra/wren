# Shortest Path Bridging (IEEE 802.1aq) {#spb}

Shortest Path Bridging replaces spanning tree with a link-state control plane: every bridge floods its links and services in IS-IS, computes shortest-path trees and forwards on all of them. Wren implements both variants of RFC 6329:

- **SPBM** (MAC-in-MAC, 802.1ah): the core forwards on backbone MACs in B-VIDs. Services are I-SIDs; each bridge says whether it transmits and/or receives each one.
- **SPBV** (Q-in-Q, 802.1ad): customer frames are tagged with the source bridge's SPVID and travel on that bridge's shortest-path tree.

Wren is the control plane only. It forms the adjacencies, floods and computes, and hands the resulting forwarding database to a data plane through `monitor spb`. It programs nothing into the Linux kernel, which has no 802.1ah bridge.

## How it runs

SPB is its own IS-IS instance, separate from `[isis]`:

- Level 1 only, point-to-point adjacencies only, with the RFC 5303 three-way handshake (RFC 6329 §7). A LAN Hello is refused.
- Hellos and LSPs list NLPID `0xC1` only. The System ID is the bridge's nodal B-MAC (§9).
- A port is either an SPB port or an `[isis]` interface, never both.
- An adjacency forms with any bridge that lists NLPID `0xC1` and shares an area (and lists the MT ID, if it is not 0). A refused Hello is shown with its reason in `show spb adjacency`. Whether the link then carries SPB traffic is decided separately; see [SPT Region and SPB use of a link](#region).
- LSPs are split over sub-TLVs, TLVs and up to 256 fragments as needed. Content that does not fit is refused at startup, never cut.
- A change to the database is recomputed at most once a second, the cadence of the IP IS-IS SPF. The computation runs off the protocol task. Only bridges with a two-way path to this one count towards its limits: beyond 1000 such bridges, or 200 000 I-SID memberships and SPBV MACs on them, a snapshot is not computed. The last computed state is then kept, but only through ports that are still up, and `show spb` says why. At most 64 issues are kept per computation; new ones are logged at most once a minute. A computation that fails is logged as an error and retried with a backoff of up to a minute; `show spb` counts the failures.
- The database holds at most `max-lsps` LSPs of other bridges. A new LSP ID beyond that is dropped and logged once a minute. The bridge's own fragments always fit.
- An LSP sequence number never wraps. If one of the bridge's fragments reaches `0xFFFFFFFF` (for example because a forged copy arrived), the fragment is purged and withdrawn for MaxAge plus ZeroAgeLifetime (21 minutes) and then restarts at 1 (ISO 10589 §7.3.16.1). This is logged as an error, and `show spb` counts such holds. Without authentication, any neighbour can do this on purpose and repeat it every 21 minutes, keeping the fragment withdrawn for as long as it likes; ISO 10589 behaves the same. More than three holds in a row log an error saying so. Authentication is the remedy: a copy without a valid digest is dropped before it is looked at.
- Purges carry the LSP header only, plus authentication (ISO 10589 §7.3.16.4).
- LSPs that a neighbour asks for with a CSNP or PSNP are queued per port and sent at most 100 a second per port.
- A port whose interface does not exist yet is retried with a backoff of up to 16 seconds; the other ports run meanwhile. `show spb adjacency` marks it `not-open (retrying)`. A port whose interface is deleted, or deleted and created again, is closed and opened again the same way.
- A Hello with the bridge's own System ID is refused (a looped port). A refused Hello tears down an up adjacency only if it came from that neighbour.

The IP IS-IS runner is unchanged whether `[spb]` is present or not. SPB needs the `spb` cargo feature, which is in the default set.

## Configure a bridge {#configuration}

This bridge has two NNI ports, two SPBM B-VIDs with different ECT algorithms, one SPBV VID, two I-SIDs and one SPBV group address:

```toml
[spb]
enabled = true
system-id = "0200.5e00.0001"
hello-interval = 1
spvid-pool = "101-199"    # the same on every bridge of the region

[[spb.interface]]
name = "ab"

[[spb.interface]]
name = "ad"
metric = 20

[[spb.bvid]]
vid = 4051
mode = "spbm"
ect = 1

[[spb.bvid]]
vid = 4052
mode = "spbm"
ect = 2

[[spb.bvid]]
vid = 100
mode = "spbv"
spvid = 101

[[spb.service]]
isid = 10000
bvid = 4051

[[spb.service]]
isid = 20000
bvid = 4052
receive = false

[[spb.spbv-mac]]
vid = 100
mac = "01:00:5e:00:00:01"
receive = false
```

Equal-cost paths are split between B-VIDs by their ECT algorithms. In a square, the two paths between opposite corners cost the same: ECT 1 (`00-80-C2-01`, lowest PATH ID) takes one, ECT 2 (`00-80-C2-02`, highest PATH ID) the other.

### `[spb]`

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `false` | Run the SPB instance. |
| `system-id` | required | The nodal B-MAC, as `xxxx.xxxx.xxxx` or `xx:xx:xx:xx:xx:xx`. Must be a unicast MAC and not all zero. |
| `bridge-priority` | `0x8000` | The 16-bit bridge priority: the high half of the Bridge ID that ECT tie-breaking uses. A multiple of 4096 (`0x1000`): IEEE 802.1Q keeps the low 12 bits for the system ID extension. |
| `sp-source-id` | low 20 bits of `system-id` | The SPSourceID used in SPBM group addresses: `1`–`0xfffff`, or `"auto"` to have it allocated (see [Identifier allocation](#allocation)). A configured one must be unique in the region; on a clash the least Bridge ID keeps it, and `show spb` reports it. On a bridge with SPBM B-VIDs it is never 0: if the low 20 bits of `system-id` are zero, set it. A bridge with only SPBV B-VIDs may keep 0. |
| `mt-id` | `0` | The IS-IS topology of the instance: `0` or `5`–`4094`. `1`–`4` are the IP topologies of RFC 5120 and `4095` is reserved. A non-zero MT ID adds the Multi-Topology TLV and uses TLV 222 for adjacencies. The SPB-MCID sub-TLV is still sent in the MT-Port-Cap TLV of MTID 0, as IEEE 802.1Q §28.12.2 requires. |
| `mcid-name` | `"IEEE802.1 SPB Default"` | The Configuration Name of the MCID (IEEE 802.1Q §13.8), at most 32 bytes. Identical on every bridge of the region. |
| `mcid-revision` | `0` | The Revision Level of the MCID, `0`–`65535`. Identical on every bridge of the region. |
| `spvid-pool` | `"3600-3999"` with SPBV, else empty | The region's SPVID pool: comma-separated VIDs and ranges (`"101-199"`, `"101-105,3600-3999"`; `""` is empty). Identical on every bridge of the region. It must not contain a `[[spb.bvid]]` VID and must contain every configured `spvid`. Unset, it is the 400 VIDs of the 802.1Q §13.8 SPB default, less any configured `vid` among them, when an SPBV `vid` is configured, and empty otherwise. |
| `digest-convention` | `"loop-free-both"` | The loop-free forwarding rules of the [agreement protocol](#agreement) (IEEE 802.1Q §28.4.3): `"loop-free-both"` holds back multicast and unicast through a port until its neighbour agrees, `"loop-free-mcast-only"` only multicast, `"off"` nothing. The value is sent in the Agreement Digest; neighbours need not use the same one. |
| `mcid-check` | `"strict"` | `"strict"` keeps a link whose neighbour advertises another MCID SPB operationally down (IEEE 802.1Q §28.2 c). `"ignore"` skips the MCID comparison; see [the MCID check](#mcid-check). |
| `area` | `"00"` | The area address. A stand-alone SPB bridge uses area 0 (RFC 6329 §9). |
| `hello-interval` | `10` | Seconds between Hellos. |
| `hello-multiplier` | `3` | Hellos missed before an adjacency is dropped, `2`–`100`. |
| `max-lsps` | `4096` | The most LSPs of other bridges the database holds, `64`–`32768`. |
| `auth-type` | `"none"` | PDU authentication, as for `[isis]`: `"none"`, `"text"` (cleartext, RFC 1195), `"hmac-md5"` (RFC 5304) or `"hmac-sha256"` (RFC 5310). With it set, every Hello, LSP, CSNP and PSNP sent carries the Authentication TLV, and one received without a valid one is dropped; a port that hears only such PDUs shows `refused "authentication failed"`. |
| `auth-key` | — | The password or key; required with any `auth-type` but `"none"`. A `"text"` password is at most 254 bytes. |
| `auth-key-id` | `1` | The Key ID of `"hmac-sha256"` (RFC 5310). |

### `[[spb.interface]]` — NNI ports

| Key | Default | Meaning |
|---|---|---|
| `name` | required | The interface, at most 15 bytes. At most 254 ports; no duplicates; not also in `[isis]`. |
| `metric` | `10` | The SPB-Metric, `1`–`16777214`. A link counts at the larger of its two ends' metrics. |
| `port-id` | `0x8000` + position | The 16-bit port identifier carried in the SPB-Metric. Its port number (low 12 bits) must be non-zero and unique. |

### `[[spb.bvid]]` — VIDs and their ECT algorithms

| Key | Default | Meaning |
|---|---|---|
| `vid` | required | A B-VID (SPBM) or Base VID (SPBV), `1`–`4094`, each listed once. At most 29, the limit of the SPB-Inst sub-TLV. |
| `mode` | required | `"spbm"` or `"spbv"`. |
| `ect` | `1` | ECT algorithm index `1`–`16`, meaning `00-80-C2-01` to `00-80-C2-10`. |
| `spvid` | — | SPBV only, and required there: this bridge's SPVID for the Base VID, `1`–`4094`, distinct from every configured VID, and one of the `spvid-pool` VIDs (IEEE 802.1Q §12.25.4.1.2). An SPVID outside the default pool is still accepted, with a warning at start, so configurations written before the pool existed keep loading; set `spvid-pool` to include it. Or `"auto"` to have one allocated from `spvid-pool` (see [Identifier allocation](#allocation)); `spvid-pool` must then not be empty. |

### `[[spb.service]]` — SPBM I-SIDs

| Key | Default | Meaning |
|---|---|---|
| `isid` | required | The I-SID, `1`–`0xffffff`. `0x0000ff` is reserved (RFC 6329 erratum 3503) and refused. |
| `bvid` | required | An SPBM `vid` from `[[spb.bvid]]`. An I-SID is listed once per B-VID. |
| `transmit` | `true` | This bridge transmits to the I-SID: it roots a multicast tree. |
| `receive` | `true` | This bridge receives the I-SID: trees of transmitters reach it. |

### `[[spb.spbv-mac]]` — SPBV addresses

| Key | Default | Meaning |
|---|---|---|
| `vid` | required | An SPBV `vid` from `[[spb.bvid]]`. |
| `mac` | required | A group MAC (multicast tree) or a unicast MAC (reached on this bridge), listed once per VID. |
| `transmit`, `receive` | `true` | As for services. |

`wren check` reports every violation of these rules with the key that causes it.

## SPT Region and SPB use of a link {#region}

The bridges of an SPT Region must allocate VIDs to the same control regimes. Each bridge summarises its allocation in an MST Configuration Identifier, the MCID (IEEE 802.1Q §13.8): the `mcid-name`, the `mcid-revision`, and an HMAC-MD5 digest of a 4096-entry table that maps every VID to an MSTID. SPB uses reserved MSTIDs (§27.4): SPBM B-VIDs map to `0xFFC`, SPBV Base VIDs to `0xFFD`, and every VID of `spvid-pool` to `0xFFF`; every other VID maps to 0. The SPVIDs the bridges actually use are not in the table, so that the MCID is the same on every bridge although each has its own SPVIDs. The pool is what they share.

So the three keys, `mcid-name`, `mcid-revision` and `spvid-pool`, and the set of `[[spb.bvid]]` VIDs with their modes must be the same on every bridge of a region. ECT algorithms are not part of the MCID.

Every Hello carries the MCID, and the same value again as the Aux MCID. The IS-IS adjacency forms by the IS-IS rules alone (§27.4.1), so LSPs flood across a region boundary too. The link carries SPB traffic only while it is **SPB operationally up** (§28.2), which is decided on every Hello:

1. **MCID.** The neighbour's MCID or Aux MCID must equal this bridge's (§28.2 c). Otherwise the link is a region boundary, and nothing else is checked.
2. **Base VIDs.** For every Base VID either end lists, if either end's Use-Flag for it is set, both ends must list it with the same ECT algorithm and mode (§28.2 d, §28.9). With both Use-Flags clear, a VID may differ, so an unused VID can be moved to another ECT algorithm one bridge at a time.
3. **No change in use.** A neighbour that changes the ECT algorithm or mode of a Base VID while a Use-Flag for it is set keeps the link down (§28.2 f). "Set" means our Use-Flag or the one in the neighbour's previous Hello; a flag that first appears together with the change does not count. The standard names no way back. Wren brings the link back when the neighbour lists the VID with this bridge's ECT algorithm and mode again (the change is undone), when both Use-Flags of the VID are clear, or when the adjacency goes down. Released that way, check 3 only takes a link down where check 2 would too; it is reported in preference, so that `show spb adjacency` names the change in use.

A link that fails is advertised with SPB-Metric `16777215` (2^24 - 1, §28.2 b). Every bridge's computation leaves such a link out, so no SPB traffic crosses it, and the port is left out of `monitor spb`. When the link passes again, its configured metric returns.

The **Use-Flag** of a Base VID in the Hello says that some bridge of the region uses it (§28.12.4 e). It is the OR of the U bits that every bridge in the database advertises for that Base VID and ECT algorithm in its SPB-Inst sub-TLV, this bridge's own included. A bridge sets U on an SPBM B-VID with a local `[[spb.service]]` and on every SPBV Base VID. The flags are recomputed whenever the database changes; a change re-checks every link and sends Hellos within a second (on the next housekeeping tick). The database can hold bridges of a neighbouring region, whose U bits then count too. That can only set more flags, which only makes check 2 stricter.

`show spb adjacency` adds `spb-oper up`, or `spb-oper down "<reason>"`, to every up adjacency:

```
cf port-id 0x8003 metric 10 neighbor 0200.5e00.0006 snpa … state Up hold 2s spb-oper down "Base VID 4052 differs with a Use-Flag set: ours 4052/02/m U, theirs 4052/03/m" (metric 16777215 advertised)
```

`show spb` prints the MCID that is sent, the MCID check, the SPVID pool (marked `(default)` when not configured) and how many adjacencies are in SPB use:

```
  mcid name "IEEE802.1 SPB Default" revision 0 digest 0060a6c59a9396d70bf88bfd7a2963f4 aux-mcid same check strict
  spvid-pool 101-110 spb-oper-up 2 of 3 adjacencies
```

### Changing a region {#region-changes}

Anything that changes the MCID splits the region until every bridge has the same change. Each of these does:

- adding or removing a `[[spb.bvid]]`, or changing its `mode`;
- changing `spvid-pool`, or, when it is not set, adding or removing an SPBV VID (the default pool leaves configured VIDs out);
- changing `mcid-name` or `mcid-revision`.

A bridge with the new MCID is a region boundary to every neighbour that still has the old one: its links are SPB operationally down until the neighbours match. Wren sends its MCID as the Aux MCID too, so there is no hitless migration through the Aux MCID (§27.4.1); extending the SPVID pool affects the MCID in the same way (§27.10). Make such a change on every bridge of the region in one maintenance window.

Changing the `ect` or `mode` of a Base VID whose Use-Flag is set is the error check 3 catches (§28.2 e). Wren still applies such a reload, and logs a warning that names the VIDs. Every neighbour then takes its link to this bridge out of SPB use until the change is undone or the VID is unused on both ends. Move a VID to another ECT algorithm while it is unused (§28.9).

**Upgrading from a release without the MCID.** Earlier wren releases sent an all-zero MCID. Under the default `mcid-check = "strict"` an upgraded bridge sees every not yet upgraded neighbour as a region boundary, so a rolling upgrade partitions the region. Either upgrade all bridges together, or set `mcid-check = "ignore"` on each upgraded bridge until the last one is done, then remove it again.

### The MCID check {#mcid-check}

`mcid-check = "ignore"` skips check 1. The Base VID checks still apply. Some deployed bridges send an all-zero MCID and Aux MCID; with `"strict"` a link to such a bridge stays SPB operationally down, as the standard requires. `"ignore"` is not conformant: a neighbour with another VID allocation can then share SPB traffic with this bridge, with the duplicated or lost frames the MCID exists to prevent (§13.8). Use it only on links to such bridges, after checking their VID allocation by hand.

## Loop prevention: the agreement protocol {#agreement}

After a topology change, bridges recompute one after another. For a moment one bridge may forward on its new trees while its neighbour still forwards on the old ones, and a multicast frame can then loop or be duplicated. The agreement protocol (IEEE 802.1Q §13.17) closes that window: a port forwards traffic the change made unsafe only once its neighbour has computed from the same database.

### The Agreement Digest {#agreement-digest}

The Agreement Digest (§28.4) summarises the database in 32 bytes:

| Bytes | Content |
|---|---|
| 0 | Format Identifier, high nibble: always 0. The low nibble is sent as 0 and ignored. |
| 1 | Convention Identifier, high nibble: 1 `off`, 2 `loop-free-both`, 3 `loop-free-mcast-only` (`digest-convention`). The low nibble is sent as 0 and ignored. |
| 2–3 | Edge Count: how many SPB-Metric advertisements the database holds. A link advertised by both ends is two edges. |
| 4–11 | Zero. |
| 12–31 | Computed Topology Digest: the sum, in 160 bits, of the MD5 signature of every edge. A signature covers both ends' Bridge IDs and the metric each advertises for the link, so both edges of a link have the same one. |

Two digests match when both have Format 0 and their Edge Counts and Computed Topology Digests are equal; the convention does not take part. A digest of another format, or a field that is not 32 bytes long, never matches.

Where §28.4 is not explicit, wren does the following:

- An advertisement whose other end does not (yet) advertise the link back is one edge, with metric 0 for the missing direction. Edges advertised with SPB-Metric `16777215` (SPB operationally down), edges of overloaded bridges, and edges of bridges still allocating their SPSourceID count with the metric they advertise.
- An edge to or from a bridge whose LSP carries no SPB-Inst for the topology is left out: the Bridge ID needs its bridge priority.
- Parallel links between the same two bridges count as two edges each, one per SPB-Metric advertisement, as §28.4.5 counts them. An LSP entry names only the neighbour, so which advertisement of one end belongs to which of the other cannot be told: each end's metrics towards the other are sorted and paired in that order. With the same metric on every parallel link, the usual case, any pairing gives the same digest; with different ones, a bridge that pairs them otherwise computes another digest, and its ports to wren never reach a match (`show spb adjacency` then says `digest mismatch`).
- The digest covers the instance's one topology (`mt-id`).

`show spb` prints the digest that is sent and how many entries are withheld right now:

```
  agreement convention loop-free-both digest 0020000a0000000000000000000000046065095fbd5197676cd704db23ccff6a edges 10 withheld 0
```

### The handshake {#agreement-handshake}

Every Hello carries the SPB-Digest sub-TLV (§28.12.3) in the MT-Port-Cap TLV of MTID 0, next to the MCID: the digest of the last computation and three fields of the port. **A**, the Agreement Number, counts the digests this port has offered, modulo 4. **D**, the Discarded Agreement Number, is the neighbour's A plus one once this bridge has computed the same digest. **V** says that this bridge's published forwarding conforms to the digest. When both ends have seen the other acknowledge their current A, a **topology match** is declared on the port. A and D let the exchange survive lost and duplicated Hellos. A change of what a port sends triggers a Hello within 100 ms (several changes in that time share one Hello), so a handshake normally takes a few Hellos each way, not a `hello-interval`.

While a match is pending, the port's forwarding is held back where the change made it unsafe. A port forwards nothing before its first match. After that, on each tree, a port towards the root accepts frames only if, in every topology for which an agreement is still outstanding (and in the one of the last match), this bridge was no farther from the root than it is now and reached it through the same neighbour; a port towards a child replicates frames only if, in each of those topologies, the same neighbour was its child there and was farther from the root than this bridge is now. Positions are kept per neighbour, not per port: with parallel links to one neighbour, a tree that moves from one of them to another is not held back. What that means for the published forwarding database:

- An SPBM or SPBV group tree whose ingress port may not forward is published with no replicate-to ports and `local no`, so that it neither loops nor delivers duplicates. The entry stays, so a data plane can tell it from a tree that is gone. An SPVID tree has no local flag; it is withheld instead, which drops its frames.
- A replicate-to port that may not forward is left out of the tree's `out` set.
- With `loop-free-both`, a unicast entry whose port may not forward on the tree rooted at the destination is withheld (not published); it returns with the match. With `loop-free-mcast-only` unicast entries are not held back; unicast then relies on the data plane's ingress check of §6.5.4.2.
- With `off`, nothing is held back. The digest is still sent and answered, so a neighbour that does hold back still reaches its match.

The changes of one computation reach `monitor spb` in one batch, multicast before unicast (§27.14.1 b). V is set on the ports once that batch has been queued for every subscriber, but only on a port whose gate has not narrowed since the batch was gated (a new agreement, the neighbour starting or stopping to send a digest, a constraint that binds more); such a port gets V from the next gating. Gating walks the whole computation (about 120 ms at the [limits](#how-it-runs), 200 000 I-SID trees), so it runs off the protocol task: after every computation, and after Hellos that change what a port may forward at most once per 100 ms, however many arrive. Until it is done, the previous publication stands.

`show spb adjacency` adds the agreement of every up adjacency:

```
ab … spb-oper up agreement tx an 0 dan 1 v 1 rx an 0 dan 1 v 1 digest same match yes outstanding 0
```

`tx` is what this port sends, `rx` the neighbour's last Hello, `digest` whether the two digests match, `outstanding` how many offered digests the neighbour has not answered yet. When the neighbour's digest has differed from this bridge's for more than three `hello-interval`s, the line ends in `(digest mismatch since N s)` and a warning with both digests is logged once; an info line follows when they agree again. A lasting mismatch means the two bridges compute from different databases (an LSP that does not reach one of them, for example, or a peer that counts edges differently), and the port stays held back until it ends.

Where §13.17 leaves room, wren does the following:

- **Distances and roles.** A bridge's distance from a root is its path cost. A port must have had the same role on the tree in every topology it is checked against (an alternate port that becomes the port towards the root waits for the next match).
- **Reordered Hellos.** A Hello whose A is one behind the neighbour's last one (A = last + 3, modulo 4) has been overtaken by a newer Hello. The standard takes its numbers anyway; its old D can then be read against a newer A of this bridge as an acknowledgement the neighbour never sent. Wren ignores such a Hello (it counts as lost, which the protocol survives) unless three in a row stay one behind, in which case the neighbour has gone back, for example by restarting. Two cases are detected neither by the standard nor by wren: two Hellos with the same A swapped, and a Hello two behind (A = last + 2, which reads the same as two ahead). The guarantee that reordering yields no false match holds between two wren bridges. Against a bridge that takes reordered Hellos' numbers as the standard says, wren may still, rarely, declare a false match when a Hello of its own is delayed across two recomputations; that, too, needs Hellos to be reordered.
- **A new neighbour**, or an adjacency that goes down, starts the agreement on that end from the beginning. The other end may not have seen the adjacency go down and keeps its state; the exchange brings the two together again. If the other end's A was 3 at that moment, its Hellos read as overtaken ones until three have arrived, so the port may stay held back for up to about two `hello-interval`s.
- **What the digest does not cover** is not held back. These change the trees or the forwarding without changing any edge: an overload bit; a bridge left out of the computation because it advertises SPSourceID 0, or taken in once its SPSourceID is allocated (routine with `sp-source-id = "auto"`); a change of I-SID membership or of an SPBV MAC.

### Upgrading and mixed regions {#agreement-upgrade}

A neighbour whose Hellos carry no SPB-Digest sub-TLV, such as an older wren, takes no part: nothing is held back on that port (RFC 6329 §13.2: digest loop prevention is not done when only one side supports it). The sub-TLV is still sent to it. So a rolling upgrade keeps forwarding on every link. Once both ends of a link run a release with the agreement protocol, a topology change holds back the affected entries on that link for the few Hellos the handshake takes. A neighbour that starts sending the sub-TLV holds back the port until the first match, and one that stops sending it releases the port; either takes effect with the next gating, within about 100 ms plus the gating itself.

## Identifier allocation {#allocation}

Every bridge needs a region-wide unique SPSourceID, and every SPBV bridge an SPVID per Base VID. Wren follows IEEE 802.1Q-2022 §27.10 for both:

- **Clashes.** When two bridges advertise the same SPSourceID, or the same SPVID, the bridge with the numerically least Bridge ID (bridge priority, then System ID) keeps it, configured or not. The other one gets no SPBM multicast trees, or roots no SPBV tree, until it advertises another value. `show spb` names both bridges. A bridge whose value was auto-allocated moves by itself; when both values are configured, the operator has to change one. Earlier builds gave a clashing SPVID to the *highest* Bridge ID (RFC 6329 §14.1) and a clashing SPSourceID to nobody.
- **SPSourceID 0** means "not allocated yet" when the bridge sets the V bit (it is auto-allocating) or has SPBM VLANs. Such a bridge is left out of every bridge's computation, as transit too, and `show spb` lists it as having no SPSourceID yet. A bridge with only SPBV VLANs and the V bit clear may advertise 0 (802.1Q §28.12.5 g); it stays a normal bridge, transit and the root of its SPVID trees. A bridge that advertises SPVID 0 for a Base VID roots no tree for it but stays on the others' trees.
- **`"auto"`.** The bridge advertises 0 until it has acquired the database. Then it takes the free values in ascending order (`1`–`0xfffff` for an SPSourceID; for an SPVID, the VIDs of `spvid-pool` minus every Base VID, so by default `3600`–`3999`), and of them the one at position *Bridge ID modulo the number of free values*. Values any other bridge advertises are never picked. The LSP carries the V bit (SPSourceID) or the A bit (SPVID). A second auto SPVID is picked the same way from what is left. Until a Base VID has its SPVID, its `[[spb.spbv-mac]]` addresses are advertised under SPVID 0 (802.1Q §28.12.9 d); no bridge acts on them before the SPVID is allocated.
- **Losing and freeing.** The allocation is re-evaluated every second. Once the database is acquired, an auto-allocated value that another bridge with a lesser Bridge ID also claims is replaced at once. Before that (for example while a new adjacency joins two networks) a held value is kept, because the claims seen may be incomplete. Values held by a bridge whose LSP is purged or ages out are free again.
- **Exhaustion.** With no SPVID free, the Base VID keeps SPVID 0 and `show spb` says `none free`; values already held are kept. An auto-allocated SPVID that a changed `spvid-pool` no longer contains is given up, and another is picked from the new pool (a pool change is a region change too, see [Changing a region](#region-changes)).

Where §27.10 leaves the choice open, wren does the following:

- *Acquired* means that every port with an up adjacency is synchronised. A port is synchronised when its neighbour has described its whole database in CSNPs since the adjacency came up (the CSNPs may arrive in any order and their ranges may overlap), and every LSP those CSNPs list as newer than the local copy has arrived. A port is also synchronised once its adjacency has been up for 30 s (three CSNP intervals) and no LSP of an ID new to the database has arrived through it for 10 s (one CSNP interval); refreshes of LSPs already held do not count. In any case it is synchronised once its adjacency has been up for 90 s. This bounded fallback covers a neighbour that sends its CSNPs before this side of the adjacency is up, or only once, or not at all, an LSP this bridge refuses (`max-lsps`, authentication), and a database that keeps growing. A new adjacency restarts this for its port; a value already held is kept meanwhile. So a port whose adjacency flaps more often than every 30 s synchronises only if its neighbour's CSNPs describe the whole database within one up period, and otherwise keeps the whole bridge from acquiring the database (held values are kept, nothing new is allocated) until the link is stable. A bridge with no up adjacency allocates once one holding time (`hello-interval` × `hello-multiplier`) has passed since it started, so a first adjacency can form first.
- An auto-allocated value also gives way to a configured value of a bridge with a *greater* Bridge ID. §27.10 would grant the value to the auto bridge, while RFC 6329 lets configured values win; giving way ends the clash under both rules.
- There is no hold-down: a lost value is replaced at the next evaluation, and the set of values to avoid grows with every loss.
- Allocations are not kept across a restart (§27.10 makes reusing them optional).
- An SPVID is allocated for every Base VID with `spvid = "auto"`; wren treats itself as a potential source on each.

`show spb` prints an auto-allocated value with `(auto)`, or `- (auto, waiting for the database)` before it has one. The `+ spb local` line of `monitor spb` carries the SPSourceID the entries were computed with (`0x00000` before allocation). When it changes, the line is sent again, first in the batch that also replaces the multicast entries with the new DA and SPSourceID; a data plane that builds the group B-DA of its own trees from it must take the new value.

## Observe the result {#inspecting-it}

```sh
wren show spb                                # instance, VIDs, counts, computation issues
wren show spb adjacency                      # ports, neighbours, states, refusals
wren show spb database                       # the SPB IS-IS LSPs
wren show spb fdb [unicast|multicast|spbv]   # the forwarding database
wren show spb path 0200.5e00.0003 [ect 2]    # the path to a bridge per VID, or under one ECT
wren monitor spb                             # the forwarding database as a stream
```

## Stream the forwarding database {#monitor}

`wren monitor spb` sends a snapshot, `% end-of-dump`, then one line per change. A `+` line installs or replaces the entry with that key; a `-` line removes it. System IDs are printed as the MACs they are. `in local` marks a tree this bridge roots; `out -` an empty port set. Ports are names, so a data plane can program replication directly.

```text
+ spb local system-id <mac> sp-source-id <hex> mt <id>
+ spb port <if> neighbor <mac>
- spb port <if>
+ spb unicast bvid <vid> mac <mac> port <if> nexthop <mac> owner <mac>
- spb unicast bvid <vid> mac <mac>
+ spb mcast bvid <vid> isid <isid> source <mac> da <mac> spsrc <hex> in <if|local> out <if,..|-> local yes|no
- spb mcast bvid <vid> isid <isid> source <mac>
+ spb spvid <spvid> base <vid> source <mac> in <if|local> out <if,..|->
- spb spvid <spvid>
+ spb spbv-mcast spvid <spvid> group <mac> base <vid> source <mac> in <if|local> out <if,..|-> local yes|no
- spb spbv-mcast spvid <spvid> group <mac>
+ spb spbv-unicast vid <vid> mac <mac> port <if> nexthop <mac> owner <mac>
- spb spbv-unicast vid <vid> mac <mac>
% end-of-dump
```

The `local` line leads the snapshot, and leads a batch in which this bridge's SPSourceID changed. A new port is announced before any entry names it, and a removed port after the last entry that named it. Within a batch and in the snapshot, multicast entries come before unicast ones. A tree or unicast entry held back by the [agreement protocol](#agreement) is published as the agreement allows: see there. An entry whose neighbour has no adjacency for a moment is left out until it has one again. `show spb fdb` prints the same entry lines without the leading `+ spb `. The changes of one computation are queued for a subscriber as one item, however many lines they are. A subscriber falls behind when more than 1024 such items, or more than 262 144 lines, wait for it; one item always may, however large. It is then disconnected with `error: monitor fell behind; reconnect`, as for the other monitor streams, and gets a fresh snapshot when it reconnects. The stream is never resynchronised in place.

## Lab

```sh
bash scripts/spb-smoke.sh
```

Four bridges in a square with HMAC-SHA-256 authentication, plus a fifth with the wrong key and a sixth that runs one B-VID under another ECT algorithm, rootless in throwaway namespaces. The lab checks that all adjacencies of the square come up and are in SPB use, that a port missing at start is opened once it appears, and that the wrong-key bridge never gets an adjacency. The sixth bridge's adjacency comes up, but its link is SPB operationally down on both ends and advertised with SPB-Metric `0xffffff`. It checks that every bridge's `show spb fdb` equals the expectation `cargo test -p wren-daemon spb::smoke` computes offline from the same configuration files, and that the two B-VIDs take different equal-cost paths. One bridge runs with `sp-source-id = "auto"`; the lab checks that it allocates a value and sets the V bit. It checks that every port of the square reaches a topology match with nothing withheld, and that when a link returns, a multicast tree is published without the returning port until the neighbour agrees and with it afterwards. It checks that `monitor spb` moves the path when a link goes down and back when it returns, and that Wireshark dissects the captured Hellos and LSPs as configured with no expert or malformed item, including the MCID, byte for byte against a digest computed offline, and the SPB-Digest in every Hello: at the end both ends send the same Agreement Digest with V set and each acknowledges the other's A.

[Lab source](https://github.com/Velstra/wren/blob/main/scripts/spb-smoke.sh).

## Security {#security}

Configure `auth-type` on every bridge. Without it:

- Any host on an NNI link can form an adjacency and flood LSPs. It can fill the slots for other bridges' LSPs (`max-lsps`) with junk, which crowds out real bridges once the slots are full. This bridge's own LSPs are always kept, and made-up bridges with no two-way path to it do not count towards its computation limits.
- It can keep this bridge's fragments withdrawn by sending copies at the largest sequence number (see [How it runs](#how-it-runs)).

With authentication, the HMAC schemes of RFC 5304 and RFC 5310 do not cover an LSP's remaining lifetime or checksum. A neighbour on the link can therefore replay a valid LSP as a purge, which causes churn until the originator floods a newer instance. The purge originator identification of RFC 6232 and the purge authentication of RFC 6233 are not implemented.

## Not yet implemented {#not-yet-implemented}

- **Data-plane acknowledgement of the agreement.** V is set once a batch has been queued for the `monitor spb` subscribers, not once a data plane has programmed it; wren does not know when that happens.
- **The full Clause 13 agreement machines.** Wren implements the §13.17 summary of the proposal and agreement machines, which holds for a bridge whose ports are all point-to-point and inside the SPT Region. There are no proposal/sync machines, no CIST and no ports at a region boundary taking part.
- **Digests over several topologies.** The Agreement Digest covers the instance's one MT topology.
- **SPT BPDUs.** The agreement runs only in IS-IS Hellos; wren sends no BPDUs (§13.17 also lets SPT BPDUs carry it).
- **Hitless MCID migration.** The Aux MCID is always the MCID. A configuration change that changes the MCID makes every link to a bridge not yet changed a region boundary until that bridge is changed too. IEEE 802.1Q §27.4.1 lets a bridge keep advertising its previous MCID as the Aux MCID during such a change; wren does not.
- **CST at region boundaries.** Wren has no CIST and sends no spanning-tree BPDUs. A link at a region boundary is simply not used for SPB traffic.
- **MSTP and PBB-TE VIDs in the MCID.** The table maps only B-VIDs, Base VIDs and the SPVID pool. Every other VID maps to the CIST (0); MSTIs and the TE-MSTID (`0xFFE`) are never assigned.
- **Allocation leftovers.** Past dynamic allocations are not kept across a restart. A bridge that cannot get an SPVID does not fall back to the common spanning tree for that VLAN as 802.1Q §27.10 describes: wren has no CST, so the bridge just sends nothing on the VLAN until it has an SPVID.
- **Data plane.** Wren streams the FDB; programming 802.1ah or SPVID forwarding is the consumer's job.

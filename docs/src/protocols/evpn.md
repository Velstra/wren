# Exchange tenant reachability with EVPN {#evpn}

Use a MAC-VRF to exchange tenant MAC addresses and an IP-VRF to exchange tenant prefixes. Each imports its own route targets. A route reflector can relay these advertisements without being a tenant VTEP.

```mermaid
flowchart LR
  a["Leaf 10.0.0.1<br/>VNI 10100, L3 VNI 50100"] <-->|iBGP, evpn| rr[Route reflector<br/>10.0.0.254]
  rr <-->|iBGP, evpn| b[Other leaf]
```

<a id="two-entities-not-one"></a>

## Configure the first router {#configuration}

This leaf advertises a MAC/IP on VNI 10100 and an IP prefix in L3 VNI 50100. Its peer is an iBGP route reflector. The other leaf uses its own addresses and matching tenant import targets.

```toml
router-id = "10.0.0.1"
[bgp]
enabled  = true
local-as = 65010
[[bgp.neighbor]]
address   = "10.0.0.254"
remote-as = 65010
passive   = true
evpn      = true
[bgp.evpn]
vtep-ip = "10.0.0.1"
srv6-locator = "fc00:0:1::/48"
[[bgp.evpn.instance]]
evi = 100
vni = 10100
advertise-mac = ["02:00:5e:00:00:01/10.100.0.1"]
[[bgp.evpn.ip-vrf]]
name = "tenant-a"
l3-vni = 50100
advertise-prefix = ["10.20.0.0/24"]
router-mac = "02:00:5e:00:00:aa"
```

<a id="the-monitor-stream"></a>

## Observe the result {#operational-visibility}

```sh
bash scripts/bgp-evpn-smoke.sh
```

On a separate running instance, inspect the same state:

```sh
wren show evpn
wren monitor evpn
```

On the receiving leaf, the test checks the remote MAC, flood VTEP, and `10.20.0.0/24` in tenant-a. The monitor emits `vni` for bridging entries and `l3vni` for routed entries.

[Lab source](https://github.com/Velstra/wren/blob/main/scripts/bgp-evpn-smoke.sh).

<a id="router-mac-is-not-optional-under-vxlan"></a>
<a id="type-5-uses-the-interface-less-model"></a>
<a id="evpn-over-srv6"></a>

## VXLAN and SRv6 service identifiers {#what-is-implemented}

For routed VXLAN traffic the IP-VRF advertises a router MAC. With `srv6-locator` configured, eligible EVPN advertisements also carry service SIDs. Use the receiving leaf’s `show evpn` and monitor output to verify the remote next hop and SID. A forwarding-plane consumer implements the encapsulation.

<a id="not-yet-implemented"></a>

## Advertise a local MAC on demand {#advertising-at-runtime}

On a running VNI, `wren evpn advertise 10100 02:00:00:00:00:cc 192.0.2.20` originates a type-2 route. Use `wren evpn withdraw 10100 02:00:00:00:00:cc` to withdraw it. Append `interface bond0` when the MAC was learned on an interface of an Ethernet Segment: the route then carries the segment's ESI. A MAC that moves onto or off a segment replaces its earlier route, and `evpn withdraw` removes the route whatever its ESI.

## Attach a host to two leaves {#multihoming}

A host bonded to two leaves sits on an Ethernet Segment. Declare the segment with the same ESI on every leaf attached to it:

```toml
[[bgp.evpn.segment]]
name       = "server-a"
esi        = "03:02:00:5e:00:00:01:00:00:01"
mode       = "all-active"      # or "single-active"
vnis       = [10100, 10101]    # instances the segment carries
interfaces = ["bond0"]         # where its MACs are learned
```

`esi` is ten colon-separated hex octets of ESI type 0 to 5; the all-zero and all-ones values are reserved. Each VNI must be a configured `[[bgp.evpn.instance]]`, and an interface belongs to at most one segment. `wren check` refuses anything else.

For each segment a leaf originates:

- an Ethernet Segment route (type 4) carrying the ES-Import Route Target derived from the ESI, so only leaves on the same segment import it;
- a per-ES Ethernet A-D route (type 1, Ethernet tag MAX-ET) carrying the ESI Label community, with the Single-Active flag in single-active mode, and the Route Targets of every instance on the segment;
- a per-EVI Ethernet A-D route (type 1, Ethernet tag 0, label = VNI) for each VNI, with that instance's RD and Route Targets.

What the leaves make of them:

- **Designated forwarder.** The leaves on a segment elect one DF per VNI with the modulus rule of RFC 7432 §8.5: order their addresses, then `DF = leaves[vni mod count]`. Every leaf arrives at the same answer. Until a peer's route arrives, a leaf is DF for everything. The election is immediate, without the 3-second DF wait timer.
- **Aliasing.** A remote leaf sends traffic for a MAC learned behind a segment to the leaf that advertised it. It also knows every leaf with a per-EVI A-D route for that segment and VNI, so it can balance across them (all-active) or keep them as backups (single-active).
- **Mass withdrawal.** When a leaf withdraws its per-ES route, every remote leaf drops it for all MACs on that segment at once. Each such MAC moves to another leaf on the segment without waiting for its type-2 withdrawal. When no leaf reaches the segment, the MAC is withdrawn.

When a BGP session to a leaf goes down, Wren withdraws every EVPN route that leaf sent, of every type, including its A-D and ES routes. Mass withdrawal follows at once. Wren does not retain EVPN routes as a graceful-restart helper, even when the leaf lists L2VPN EVPN in its capability.

```sh
bash scripts/bgp-evpn-multihoming-smoke.sh
wren show bgp evpn es
```

`show bgp evpn es` lists each local segment with its peers, the DF per VNI, and, for every segment, the leaves that reach it and the alias set per VNI. `show evpn` marks a multihomed MAC with its ESI. `monitor evpn` streams the same state as [`es`, `df`, `ad`, `alias` and `mac-es` lines](../monitoring.md#streaming-evpn--wren-monitor-evpn).

Wren is the control plane here. It elects the DF and publishes the split-horizon facts: which leaves share a segment and which MACs sit behind one. Blocking BUM traffic on a non-DF and filtering traffic that arrives from a segment peer are the forwarding plane's job. Under VXLAN the ESI label is 0, and the forwarding plane filters by source VTEP (local bias, RFC 8365 §8.3.1). Only the modulus election is implemented: a peer that asks for another algorithm (RFC 8584) is reported in `show bgp evpn es`, but the modulus is still used.

[Lab source](https://github.com/Velstra/wren/blob/main/scripts/bgp-evpn-multihoming-smoke.sh).

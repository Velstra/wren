# OSPFv2 on a point-to-point link {#ospfv2}

Use OSPFv2 to advertise IPv4 routes inside an area. The first checkpoint is a Full adjacency; the link-state database and the Linux route table answer different questions.

<a id="topologies-that-work-today"></a>

## Configure the first router {#configuration}

This is router A on the test veth pair. Router B uses its own router ID, the interface on the opposite end, and the same network type and area.

```toml
router-id = "10.0.0.1"
[ospf]
enabled = true
interfaces = ["veth0"]
network-type = "point-to-point"
```

<a id="testing-it"></a>

## Observe the result {#inspecting-it}

```sh
bash scripts/ospf-show-smoke.sh
```

On a separate running instance, inspect the same state:

```sh
wren show ospf neighbors
wren show ospf interfaces
wren show ospf database
```

The lab runs its own queries before cleanup and checks for the neighbor in `Full` state and the interface in `PtP` state. `wren show ospf neighbors` steps through the RFC 2328 states on the way:

```mermaid
stateDiagram-v2
  direction LR
  [*] --> Down
  Down --> Init: Hello seen
  Init --> TwoWay: our ID in its Hello
  TwoWay --> ExStart: form adjacency
  ExStart --> Exchange
  Exchange --> Loading: database described
  Loading --> Full: LSAs received
  Exchange --> Full: nothing to request
```

[Lab source](https://github.com/Velstra/wren/blob/main/scripts/ospf-show-smoke.sh).

## Advertise a loopback address {#loopback}

Add `lo` to the interfaces to make a router reachable at an address that does not depend on one link, for example for iBGP between loopbacks:

```toml
[ospf]
enabled = true
interfaces = ["veth0", "lo"]
network-type = "point-to-point"
```

- Every IPv4 address on `lo` is advertised as a host route (`/32`) with metric 0, whatever its configured mask (RFC 2328 §12.4.1). An address in `127.0.0.0/8` is never used or advertised, on any interface.
- Wren sends no OSPF packets on a loopback. `wren show ospf interfaces` lists each of its addresses in state `Loopback`.
- On any other interface, a dummy for example, the subnet is advertised with the interface cost.
- If an interface has addresses in several subnets, Wren forms adjacencies in the subnet of the first one and advertises the others as stub networks, on passive interfaces too. Set `secondary-subnets = false` in `[ospf]` to advertise only the subnet of the first address, for example to keep a management subnet out of OSPF. The subnet still leaves the router if `redistribute` names `connected` and another protocol runs on the interface.
- [Virtual addresses](static-connected.md#virtual-addresses) are not advertised.

Wren reads the addresses when OSPF starts.

[Lab source](https://github.com/Velstra/wren/blob/main/scripts/loopback-prefix-smoke.sh), for all protocols.

### Upgrade from Wren 0.6 or older {#subnets-upgrade}

Wren 0.6 and older advertised only the subnet of the first address of an interface, and on `lo` that was `127.0.0.0/8`. After the upgrade:

- The further subnets of every OSPF interface become visible to the other routers. Check the addresses of the interfaces first, and use `secondary-subnets = false` if one of them must stay private.
- `127.0.0.0/8` disappears, and each other address on `lo` appears as a `/32`.

The other protocols change as well, see [the upgrade notes for connected networks](static-connected.md#connected-upgrade).

## Use the same MTU on both ends {#mtu}

Each Database Description packet names the MTU of the interface it leaves on. A router rejects one that names a larger MTU than its own interface has (RFC 2328 §10.6), so with unequal MTUs the Hellos keep working and the adjacency stays in `ExStart` or `Exchange`. Wren reads the MTU from the interface. The router with the smaller MTU logs one warning per neighbor with both values:

```text
WARN OSPFv2 Database Description rejected: the neighbour's MTU is larger than this interface's, … interface=veth0 neighbor=10.0.0.2 neighbor_mtu=9000 interface_mtu=1500
```

Set the same MTU on both interfaces. Wren looks at the MTU every second: a waiting adjacency continues without a restart, and one that is already `Full` stays up. If the MTU cannot be read, Wren logs a warning and keeps the last known value, or 1500 if there is none.

The MTU also limits what Wren sends. Database descriptions, requests, updates and acknowledgments are split into packets that fit. Only a single LSA that is larger than the MTU is left to IP fragmentation, and a database description that has to be repeated just after the MTU was lowered.

If the MTUs cannot be made equal, disable the check on the router with the smaller one. This applies to all OSPF interfaces, and packets larger than its MTU can still be lost on the link:

```toml
[ospf]
mtu-ignore = true
```

Lab sources, for OSPFv2 and OSPFv3: [MTU](https://github.com/Velstra/wren/blob/main/scripts/ospf-mtu-smoke.sh), [packet loss and an MTU change during the exchange](https://github.com/Velstra/wren/blob/main/scripts/ospf-loss-smoke.sh).

### Upgrade from Wren 0.6 or older {#mtu-upgrade}

Wren 0.6 and older always names an MTU of 1500, whatever the interface has, and rejects a neighbor that names more. If the MTU of a link is not 1500, the adjacency between an old and a new Wren stays down from the restart of the first router until the second one is upgraded too. Links with an MTU of 1500 are not affected.

| MTU on both ends | What happens with one end upgraded | What to do |
|------------------|------------------------------------|------------|
| 1500 | The adjacency forms. | Upgrade in any order. |
| More than 1500 | The old router rejects the new one, without a warning in its log. `mtu-ignore` on the new router does not help. | Upgrade both ends together, or set the MTU of both interfaces to 1500 first and raise it again when both are upgraded. |
| Less than 1500, such as a tunnel | The new router rejects the old one and logs the MTU warning. | Upgrade both ends together, or set `mtu-ignore = true` on the new router until the old one is upgraded. |

Two old routers also became neighbors when the MTUs of their interfaces differed. After the upgrade they do not: set the same MTU on both ends.

<a id="stub-areas-rfc-2328-36"></a>
<a id="nssa-areas-rfc-3101"></a>
<a id="totally-stubby-and-totally-nssa-areas"></a>
<a id="injecting-a-default-into-a-plain-nssa-rfc-3101-23"></a>

## Choose an area type {#what-is-implemented}

Stub areas suppress external LSAs. An NSSA may originate local externals as type 7. An ABR can inject a default into a plain NSSA. Use the [stub](https://github.com/Velstra/wren/blob/main/scripts/ospf-stub-area-smoke.sh), [NSSA default](https://github.com/Velstra/wren/blob/main/scripts/ospf-nssa-default-smoke.sh), or [totally stubby](https://github.com/Velstra/wren/blob/main/scripts/ospf-totally-stubby-smoke.sh) lab to check what each router learns.

A type-7 LSA names a forwarding address, the router in the NSSA that traffic is sent to: the next hop of the redistributed route if it is on a network of the NSSA, or else an address of the ASBR there. A border router translates a type-7 LSA to type 5 only if it can reach that address in the NSSA. If an external route is missing although its LSA is in the database, run Wren with `RUST_LOG=wren=debug`: it names every external LSA whose forwarding address has no internal route or is an address of the router itself. The latter is normal on the router of a VRRP pair that holds the virtual address, if another router has a route via that address. The route is installed as soon as the address moves away.

Give a router with several areas an interface in the backbone, area `0.0.0.0`. Only then is it an area border router that leads traffic from one area to the other (RFC 3509). A loopback interface is enough for the role, but the areas reach the rest of the network only over a backbone that is connected.

### Upgrade an NSSA from Wren 0.6 or older {#nssa-upgrade}

Wren 0.6 and older ignores external routes with a forwarding address, and its own type-7 LSAs have none, so a new border router does not translate them. Upgrade in this order:

1. The Wren routers that have no interface in the NSSA.
2. All Wren routers of the NSSA together. Its area border routers belong to this step.

Do not upgrade an area border router in the first step. It would stop translating the type-7 LSAs of the older ASBRs, and their external routes would be missing in the whole AS until the ASBRs are upgraded too. Between the two steps nothing is missing. OSPF without an NSSA is not affected.

<a id="authentication-rfc-2328-d"></a>

## Authenticate the packets {#authentication}

Set the same key and key ID on every router of the link. The key has at most 16 bytes. There is only one key at a time: when you change it, the adjacencies are down until every router of the link has the new one.

```toml
[ospf]
auth-type = "md5"
auth-key = "a-secret-key"
auth-key-id = 1
```

Every packet carries a sequence number that starts from the clock and rises with each packet. A neighbor drops lower ones as replays, so the numbers must not fall back when Wren restarts, even if the clock was set back in the meantime. Wren therefore keeps the highest number in a small file, `ospf-auth-seq-<router-id>` (`ospf3-auth-seq-<router-id>` for OSPFv3). It is written to `$STATE_DIRECTORY`, which systemd sets for a unit with `StateDirectory=`, or else to the directory of the control socket. The default there, `/run/wren`, survives a restart of Wren but not a reboot. Use a state directory on a router whose clock may be wrong after a reboot.

If the file is lost and the clock was set back, the neighbors drop Wren's packets until the dead interval is over and then accept it as a new neighbor. Wren treats its neighbors the same way.

<a id="not-yet-implemented"></a>

## Redistribution and authentication {#redistribution-from-the-rib}

Configure redistribution deliberately on the ASBR and inspect the receiving router’s database. Separate regression cases cover [redistribution](https://github.com/Velstra/wren/blob/main/scripts/ospf-redistribute-smoke.sh) and [authentication](https://github.com/Velstra/wren/blob/main/scripts/ospf-auth-smoke.sh). Review the [coverage notes](../roadmap.md) before relying on an optional extension.

If networks have the same address and different masks, such as 10.0.0.0/8 and 10.0.0.0/16, only one of them can have 10.0.0.0 as its Link State ID. The other one has an ID with host bits set, such as 10.0.255.255, in `wren show ospf database` (RFC 2328 appendix E). The mask in the LSA decides which network is meant. A network keeps its ID as long as it is announced. After a restart of Wren the networks can have swapped their IDs, because the one that comes first gets the plain address. Neighbors replace the old LSAs then.

An LSA whose sequence number has reached the last one, `0x7fffffff`, is withdrawn and then originated again with the first number (RFC 2328 section 12.1.6). In normal operation this never happens, but a forged LSA can cause it. Until the new LSA has arrived, its routes are missing at the neighbors: for some seconds, and at an FRR neighbor for up to a minute. This applies to OSPFv3 too.

## Limits {#limits}

- While a neighbor restarts gracefully (RFC 3623), Wren keeps the routes through it for the grace period the neighbor asks for, at most 30 minutes. During that time neither the dead interval nor BFD takes them away, so if the neighbor does not come back, its traffic is lost until the period ends. Wren does not end the help early when the topology changes (RFC 3623 §3.2). Wren always helps; there is no setting to turn it off. On a LAN Wren answers the Database Description of a neighbor that it helps only after that neighbor's next Hello has listed Wren, not at once as RFC 2328 §10.6 says, because the first Hello after a restart does not name the designated router yet.
- A graceful restart of Wren itself (`graceful-restart`, OSPFv2 only) does not keep the traffic that passes through Wren. While Wren is down everything is forwarded, but when it starts again it removes its old routes from the kernel, and with more than one neighbor its first Router-LSA does not list all of them yet. In a test with three routers in a row, forwarding through the middle one stopped for about 5 seconds after its start, with a Hello interval of 1 second. No packet was lost in the tests with one neighbor and traffic to a network of the restarting Wren itself.
- Every Wren border router of an NSSA translates type-7 LSAs to type 5. RFC 3101 has the border routers elect one of them. The routes are the same, but the backbone carries an LSA from each.

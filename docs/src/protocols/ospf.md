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

## Use the same MTU on both ends {#mtu}

Each Database Description packet names the MTU of the interface it leaves on. A router rejects one that names a larger MTU than its own interface has (RFC 2328 §10.6), so with unequal MTUs the Hellos keep working and the adjacency stays in `ExStart` or `Exchange`. Wren reads the MTU from the interface. The router with the smaller MTU logs one warning per neighbor with both values:

```text
WARN OSPFv2 Database Description rejected: the neighbour's MTU is larger than this interface's, … interface=veth0 neighbor=10.0.0.2 neighbor_mtu=9000 interface_mtu=1500
```

Set the same MTU on both interfaces. Wren looks at the MTU every second: a waiting adjacency continues without a restart, and one that is already `Full` stays up. If the MTU cannot be read, Wren logs a warning and keeps the last known value, or 1500 if there is none.

The MTU also limits what Wren sends. Database descriptions, requests, updates and acknowledgments are split into packets that fit. Only a single LSA that is larger than the MTU is left to IP fragmentation.

If the MTUs cannot be made equal, disable the check on the router with the smaller one. This applies to all OSPF interfaces, and packets larger than its MTU can still be lost on the link:

```toml
[ospf]
mtu-ignore = true
```

[Lab source](https://github.com/Velstra/wren/blob/main/scripts/ospf-mtu-smoke.sh), for OSPFv2 and OSPFv3.

<a id="stub-areas-rfc-2328-36"></a>
<a id="nssa-areas-rfc-3101"></a>
<a id="totally-stubby-and-totally-nssa-areas"></a>
<a id="injecting-a-default-into-a-plain-nssa-rfc-3101-23"></a>

## Choose an area type {#what-is-implemented}

Stub areas suppress external LSAs. An NSSA may originate local externals as type 7. An ABR can inject a default into a plain NSSA. Use the [stub](https://github.com/Velstra/wren/blob/main/scripts/ospf-stub-area-smoke.sh), [NSSA default](https://github.com/Velstra/wren/blob/main/scripts/ospf-nssa-default-smoke.sh), or [totally stubby](https://github.com/Velstra/wren/blob/main/scripts/ospf-totally-stubby-smoke.sh) lab to check what each router learns.

<a id="authentication-rfc-2328-d"></a>
<a id="not-yet-implemented"></a>

## Redistribution and authentication {#redistribution-from-the-rib}

Configure redistribution deliberately on the ASBR and inspect the receiving router’s database. Separate regression cases cover [redistribution](https://github.com/Velstra/wren/blob/main/scripts/ospf-redistribute-smoke.sh) and [authentication](https://github.com/Velstra/wren/blob/main/scripts/ospf-auth-smoke.sh). Review the [coverage notes](../roadmap.md) before relying on an optional extension.

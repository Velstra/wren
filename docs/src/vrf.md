# Separate tenant routes with VRFs {#vrfs--route-distinguishers}

A named VRF directs selected routes into a dedicated Linux table. A BGP instance bound to it uses the VRF’s routing domain for its session as well.

```mermaid
flowchart LR
  st["[[static]] vrf = blue"] --> rib[VRF blue RIB]
  bgp["[bgp] vrf = blue"] <--> rib
  rib --> t100[Linux table 100]
  other[Routes without vrf] --> main[Linux main table]
```


## Configure the first router {#configuration}

This fixture uses a Linux VRF master named blue and table 100. The test script creates the Linux devices. The Wren TOML binds BGP and a static prefix to that domain; its permissive eBGP policy is limited to the isolated lab.

```toml
router-id = "10.0.0.1"
[[vrf]]
name  = "blue"
table = 100
[[static]]
prefix = "10.99.0.0/24"
via    = "10.9.0.100"
vrf    = "blue"
[bgp]
enabled             = true
local-as            = 65001
vrf                 = "blue"
redistribute        = ["static"]
ebgp-require-policy = false
[[bgp.neighbor]]
address   = "10.9.0.2"
remote-as = 65002
```


## Observe the result {#operational-view}

```sh
bash scripts/vrf-bgp-smoke.sh
```

On a separate running instance, inspect the same state:

```sh
ip route show table 100
wren show routes
```

The receiving router learns `10.99.0.0/24 via 10.9.0.1` in table 100. The same prefix is absent from the main table.

[Lab source](https://github.com/Velstra/wren/blob/main/scripts/vrf-bgp-smoke.sh).

## Redistribute within one table {#redistribution}

A protocol instance announces the routes of the table it runs in: the main table, or the table of its `vrf`. `redistribute` and `redistribute-static` do not see routes of other tables, and the same prefix may exist in several of them. To announce the routes of a VRF, run the instance in that VRF, or [export them to VPNv4](#vpnv4). OSPFv3 and RIPng have no `vrf` setting and always use the main table. [Test for every protocol](https://github.com/Velstra/wren/blob/main/scripts/vrf-redistribute-smoke.sh).

<a id="route-maps"></a>

## Distinguish table selection from route policy {#route-distinguishers}

The Linux table number selects a forwarding domain. A route distinguisher identifies a route in VPN-related contexts. VRF import and export route-maps decide what enters the VRF RIB or reaches the FIB. [Static table isolation and route-map example](https://github.com/Velstra/wren/blob/main/scripts/vrf-smoke.sh).

## Exchange VRF routes with another PE {#vpnv4}

A VRF can also exchange its routes with other provider-edge routers over BGP/MPLS L3VPN (VPNv4). `rd` and `rt-export` identify and tag what the VRF exports, and `vpn-export` selects which of its routes to export. `rt-import` decides which received routes the VRF takes in, and `vpn-label` sets the label. The session runs in the default VRF, on neighbours with `vpnv4 = true`.

```toml
[[vrf]]
name       = "blue"
table      = 100
rd         = "65000:1"
rt-import  = ["65000:100"]
rt-export  = ["65000:100"]
vpn-export = ["static", "connected"]
```

Imported routes are RIB-only by default: they appear in `wren show routes` marked `rib-only` but not in table 100, because forwarding them needs an MPLS dataplane that Wren does not provide. `vpn-install = true` installs them as plain IP routes. Route targets, not the VRF's route-maps, decide what a VRF imports. See [VPNv4 in the BGP guide](protocols/bgp.md#vpnv4-l3vpn-rfc-4364) for the full key list, label allocation and limits.

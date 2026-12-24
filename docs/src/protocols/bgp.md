# BGP on Linux {#bgp-4}

Wren can carry an IPv4 prefix across a peering link with only IPv6 addresses. Use the example below to verify both the negotiated next hop and the installed Linux route.

<a id="extended-next-hop--ipv4-over-ipv6-rfc-5549"></a>
<a id="configuration"></a>
<a id="ipv6-unicast--mp-bgp-rfc-4760"></a>
<a id="link-local-next-hops-rfc-2545"></a>

## Peer over an IPv6-only link {#ipv6-transport-true-unnumbered}

The lab connects AS 65001 to AS 65002 over `2001:db8::/64`. Router B originates `10.99.0.0/24`. A and B negotiate extended next-hop encoding; the 32-bit router IDs do not need to be assigned to the peering interfaces.

```mermaid
flowchart LR
  A["Router A · AS 65001<br/>2001:db8::1"] <-->|"eBGP, extended next hop"| B["Router B · AS 65002<br/>2001:db8::2"]
  B -.->|"10.99.0.0/24 via 2001:db8::2"| A
```

**Router A · receiving peer**

```toml
router-id = "10.0.0.1"
[bgp]
enabled             = true
local-as            = 65001
ebgp-require-policy = false
[[bgp.neighbor]]
address          = "2001:db8::2"
remote-as        = 65002
extended-nexthop = true
```

**Router B · originating peer**

```toml
router-id = "10.0.0.2"
[bgp]
enabled             = true
local-as            = 65002
network             = ["10.99.0.0/24"]
next-hop6           = "2001:db8::2"
ebgp-require-policy = false
[[bgp.neighbor]]
address          = "2001:db8::1"
remote-as        = 65001
passive          = true
extended-nexthop = true
```

The example sets `ebgp-require-policy = false` for this isolated two-router test. For deployment, attach explicit import and export filters as in the [configuration guide](../configuration.md#route-filters--filter-and-import).



<a id="operational-visibility"></a>

## Verify the route in Linux {#testing-it}

From the checkout root on Linux with iproute2 and user/network namespaces enabled:

```sh
bash scripts/bgp-unnumbered-smoke.sh
```

| Inspect | What the lab checks |
| --- | --- |
| `wren show bgp neighbors` | `2001:db8::2 AS 65002 Established` |
| `wren show bgp` | `10.99.0.0/24` has an IPv6 next hop |
| `ip -4 route show proto bgp` | `10.99.0.0/24 via inet6 … dev veth0` |

For a directly connected peer the next hop may be link-local. Check the egress interface alongside that address. If the peer is up but the route is absent, check address-family negotiation and eBGP policy first. [Full test fixture](https://github.com/Velstra/wren/blob/main/scripts/bgp-unnumbered-smoke.sh).


<a id="route-policy--per-neighbour-import--export-filters"></a>
<a id="turning-it-off-where-you-mean-it"></a>

## Filter what an eBGP peer can exchange {#default-deny-without-policy-rfc-8212}

The default eBGP policy requires explicit filters for each direction. The [configuration example](../configuration.md#route-filters--filter-and-import) admits one prefix per direction. Run `bash scripts/bgp-default-deny-smoke.sh` to compare the cases: neither filter, import only, export only, both, and both with `default = "reject"`. A peer can remain Established throughout while its usable route set changes.

Without an `import` filter, wren takes no route of any address family from an eBGP peer, and without an `export` filter it sends none. One filter per direction is enough for all families the session carries. FRR asks for a policy in each address family instead.

The filter itself matches unicast routes only. EVPN, FlowSpec, SR Policy, BGP-LS and VPN-IPv4 routes all pass, whatever its prefixes and its `default` say. So a filter with `default = "reject"` is the policy for a session that carries only these families: unicast routes stay out, and the others cross.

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

To keep a family from a peer, leave its key (`evpn`, `flowspec`, `srpolicy`, `link-state`, `vpnv4`) out of that neighbor. `require-policy = false` opens every family in both directions, unicast included.

A route that carries `no-export`, `no-advertise` or `no-export-subconfed` (RFC 1997) is held back from the peers these name, whatever the export filter does with it. The community counts if the route has it before the export filter runs: from the peer it was learned from, from `community`, or from the filter it was redistributed through. When the export filter of a neighbor sets `no-export`, the route is sent with it, which asks that neighbor to keep the route in its own AS. To hold a route back from one neighbor, reject it in the export filter.


## Keep a session over a short link failure {#fast-external-failover}

When the link to a directly connected external neighbor goes down, or the one to a neighbor with a link-local address, Wren ends the session at once and removes its routes. FRR and most other routers do the same. An interruption of a fraction of a second is enough: the session has to be set up again and the routes exchanged once more.

If traffic has no other path anyway, it can be better to let the session wait:

```toml
[bgp]
enabled                = true
local-as               = 65001
fast-external-failover = false   # default: true
```

It then survives an interruption shorter than the hold time, if the neighbor keeps it as well. The other side of this: a neighbor that is really gone is only noticed when the hold time ends, or by [BFD](bfd.md).

A link that goes down also ends the graceful restart of the neighbor behind it, and the routes kept for it are removed. A neighbor whose link drops when it restarts therefore gains nothing from graceful restart, unless `fast-external-failover = false` keeps the routes.

The setting applies to all neighbors of a `[bgp]` section. It takes effect when Wren starts. A SIGHUP reload does not change it.


## Carry VRF routes between PEs with VPNv4 {#vpnv4-l3vpn-rfc-4364}

BGP/MPLS IP VPNs (RFC 4364) let two provider-edge routers exchange the routes of many [VRFs](../vrf.md) over one BGP session. Each route travels as a VPN-IPv4 route (AFI 1 / SAFI 128): its VRF's route distinguisher (RD) makes overlapping customer prefixes unique, its route targets (RTs) decide which VRFs on the far side import it, and an MPLS label names the VRF it came from.

Wren implements the **control plane**. It negotiates the family, advertises and imports VPN routes, and reports labels and imports to a dataplane through `wren monitor vpnv4`. Wren itself pushes and pops no labels: it has no MPLS dataplane. For that reason an imported route stays out of the Linux table unless you opt in (see the install policy below).

```mermaid
flowchart LR
  subgraph A["PE A · 10.0.12.1"]
    ab["blue · rd 65000:1<br/>exports 10.1.1.0/24"]
    ar["red · rd 65000:2"]
  end
  subgraph B["PE B · 10.0.12.2"]
    bb["blue · imports rt 65000:100"]
    br["red · imports rt 65000:200"]
  end
  A <-->|"iBGP, vpnv4 = true"| B
  ab -.->|"rd 65000:1 10.1.1.0/24 label 16 rt 65000:100"| bb
```

**PE A · exports blue**

```toml
router-id = "10.0.12.1"
[[vrf]]
name       = "blue"
table      = 100
rd         = "65000:1"
rt-import  = ["65000:100"]
rt-export  = ["65000:100"]
vpn-export = ["static"]
[[static]]
prefix    = "10.1.1.0/24"
blackhole = true
vrf       = "blue"
[bgp]
enabled  = true
local-as = 65000
[[bgp.neighbor]]
address   = "10.0.12.2"
remote-as = 65000
vpnv4     = true
```

**PE B · imports into blue**

```toml
router-id = "10.0.12.2"
[[vrf]]
name      = "blue"
table     = 100
rt-import = ["65000:100"]
[bgp]
enabled  = true
local-as = 65000
[[bgp.neighbor]]
address   = "10.0.12.1"
remote-as = 65000
vpnv4     = true
passive   = true
```

The BGP session runs in the default VRF; the customer VRFs need no BGP instance of their own.

| Key | Where | Meaning |
| --- | --- | --- |
| `vpnv4 = true` | `[[bgp.neighbor]]` | Offer AFI 1 / SAFI 128. VPN routes are sent only once both sides advertise it, and only a neighbour with this set may add or withdraw VPN routes. |
| `rd` | `[[vrf]]` | The VRF's route distinguisher (`asn:nn`, `a.b.c.d:nn` or `4-octet-asn:nn`). Required to export; two exporting VRFs may not share one. |
| `rt-export` | `[[vrf]]` | Route targets attached to every exported route. Same three forms, optionally prefixed `rt:`. Required to export. |
| `rt-import` | `[[vrf]]` | Route targets that admit a received route into this VRF. A route carrying any one of them is imported. |
| `vpn-export` | `[[vrf]]` | Source protocols (`static`, `connected`, `ospf`, …) whose best routes in the VRF's table are exported. `bgp` is refused. Empty exports nothing. |
| `vpn-label` | `[[vrf]]` | The VRF's label, 16 to 1048575. If unset, Wren assigns the lowest unused label from 16 upwards, in configuration order. |
| `vpn-install` | `[[vrf]]` | Also program imported routes into the VRF's Linux table. Defaults to `false`. |

**Export.** Each exporting VRF follows its own table only. Its best routes of the `vpn-export` protocols go to every VPNv4 neighbour, with the VRF's RD, its `rt-export` targets, its label, and next-hop-self (the session's IPv4 address behind an all-zero RD). One label per VRF means a dataplane pops the label and looks the packet up in that VRF's table. A withdrawal is sent with the RFC 8277 compatibility label.

**Import.** A received route is kept per RD and prefix, with the usual best-path selection across peers. Every VRF whose `rt-import` intersects the route's RTs imports it as a BGP route via the advertised next hop. If several RDs carry the same prefix into one VRF, the VRF picks one with the same decision process. A withdrawal, a session going down and a removed neighbour each take the route out of every VRF that imported it. Route targets alone decide VRF membership: neither the VRF's `import` and `export` route-maps nor per-neighbour `import` and `export` filters apply to this family. The RFC 8212 default-deny for policy-less eBGP peers does apply.

**Install policy.** By default an imported route is **RIB-only**. It is selected and redistributed like any route, and `wren show routes` lists it with `rib-only`, but Wren never writes it to the Linux table, because forwarding it correctly requires pushing the label. With `vpn-install = true`, Wren installs it as a plain IP route via the advertised next hop, with no label. That is correct only where the next hop forwards unlabelled traffic for this VRF, such as a lab or a single-hop setup. The next hop must also resolve from the VRF's table; Linux accepts a gateway it can reach through the main table.

Inspect the result:

```sh
wren show bgp vpnv4      # exported routes, then the best received path per RD and prefix
wren show bgp vpnv4 vrf  # each VRF's RD, label, RTs, install policy and imports
wren monitor vpnv4       # label bindings and imports for a dataplane
```

```text
rd 65000:3 prefix 10.3.3.0/24 label 16 local vrf blue rt 65000:100
rd 65000:1 prefix 10.1.1.0/24 label 16 nh 10.0.12.1 from 10.0.12.1 rt 65000:100 vrf blue
```

A received route that no VRF imports is listed with `vrf -`. [The two-PE lab](https://github.com/Velstra/wren/blob/main/scripts/bgp-vpnv4-smoke.sh) checks both directions, RT-based import into one VRF but not another, RIB-only versus installed imports, the monitor feed, and withdrawal on reload and on session loss:

```sh
bash scripts/bgp-vpnv4-smoke.sh
```

**Not covered:** VPN-IPv6 (VPNv6), an MPLS dataplane, RT-constraint (RFC 4684), inter-AS options, route reflection of VPN routes, and leaking between two local VRFs without a peer. VPN settings take effect when Wren starts. A SIGHUP reload does not change them.

## Session states {#session-states}

`wren show bgp neighbors` prints each peer's RFC 4271 state:

```mermaid
stateDiagram-v2
  [*] --> Idle
  Idle --> Connect: start
  Connect --> OpenSent: TCP up
  Connect --> Active: TCP failed
  Active --> OpenSent: TCP up
  Active --> Connect: ConnectRetry
  OpenSent --> OpenConfirm: OPEN received
  OpenConfirm --> Established: KEEPALIVE received
  Established --> Idle: hold timer, NOTIFICATION or TCP failure
```

A manual stop or a received NOTIFICATION returns any state to Idle. An UPDATE in OpenSent or OpenConfirm, a KEEPALIVE in OpenSent, or a second OPEN is an FSM error: Wren sends NOTIFICATION code 5, drops the connection and returns to Idle.

## Change and observe sessions {#what-is-implemented}

[Add or remove a peer while other sessions stay up](../monitoring.md#configuration-hot-reload--sighup). For other protocol mechanisms, each linked lab below includes both ends and the assertions made on the receiver. From the checkout root, run `bash scripts/<lab-name>-smoke.sh`.


### Select and propagate paths

| Capability | What to verify | Lab |
| --- | --- | --- |
| <a id="4-octet-as-numbers-rfc-6793"></a>Four-octet ASNs | Negotiate a four-byte ASN across a peering session. | [bgp-4octet](https://github.com/Velstra/wren/blob/main/scripts/bgp-4octet-smoke.sh) |
| <a id="multipath-ecmp"></a>Equal-cost next hops | Check that two eligible paths produce a multipath kernel route. | [bgp-multipath](https://github.com/Velstra/wren/blob/main/scripts/bgp-multipath-smoke.sh) |
| <a id="add-path-rfc-7911"></a>ADD-PATH | Compare one path with multiple path IDs announced to an IPv4 peer. | [bgp-add-path](https://github.com/Velstra/wren/blob/main/scripts/bgp-add-path-smoke.sh) |
| <a id="redistribution"></a>Redistribution | Originate selected routes from another protocol in BGP. | [bgp-redistribute](https://github.com/Velstra/wren/blob/main/scripts/bgp-redistribute-smoke.sh) |
| <a id="propagation-transit"></a>Transit | Observe the AS path after an advertisement crosses a transit AS. | [bgp-propagate](https://github.com/Velstra/wren/blob/main/scripts/bgp-propagate-smoke.sh) |
| <a id="route-reflection-rfc-4456"></a>Route reflection | Relay a route between iBGP clients without a direct client-to-client session. | [bgp-route-reflection](https://github.com/Velstra/wren/blob/main/scripts/bgp-route-reflection-smoke.sh) |
| <a id="confederations-rfc-5065"></a>Confederations | Compare AS paths inside the confederation and at the external edge. | [bgp-confederation](https://github.com/Velstra/wren/blob/main/scripts/bgp-confederation-smoke.sh) |
| <a id="default-originate"></a>Default origination | Limit which neighbor receives the advertised default. | [bgp-default-originate](https://github.com/Velstra/wren/blob/main/scripts/bgp-default-originate-smoke.sh) |
| <a id="address-aggregation-rfc-4271-9222"></a>Address aggregation | Compare the summary and its contributing prefixes. | [bgp-aggregate](https://github.com/Velstra/wren/blob/main/scripts/bgp-aggregate-smoke.sh) |


### Tag and validate routes

| Capability | What to verify | Lab |
| --- | --- | --- |
| <a id="communities-rfc-1997"></a>Standard communities | Recognize community attributes at the receiving peer. | [bgp-community](https://github.com/Velstra/wren/blob/main/scripts/bgp-community-smoke.sh) |
| <a id="per-prefix-communities-via-the-export-filter"></a>Per-prefix tags | Apply tags selectively with a neighbor export filter. | [bgp-export-filter](https://github.com/Velstra/wren/blob/main/scripts/bgp-export-filter-smoke.sh) |
| <a id="large-communities-rfc-8092"></a>Large communities | Observe the global administrator and two local values on a received route. | [bgp-large-community](https://github.com/Velstra/wren/blob/main/scripts/bgp-large-community-smoke.sh) |
| <a id="extended-communities-rfc-4360"></a>Extended communities | Inspect extended community attributes after exchange. | [bgp-ext-community](https://github.com/Velstra/wren/blob/main/scripts/bgp-ext-community-smoke.sh) |
| <a id="rpki-origin-validation-rfc-6811"></a>Origin validation | Compare Valid, Invalid and NotFound results against local ROAs. | [bgp-rpki](https://github.com/Velstra/wren/blob/main/scripts/bgp-rpki-smoke.sh) |
| <a id="fetching-roas-over-rtr-rfc-8210"></a>RTR cache | Fetch ROAs from a validating cache and check how invalid origins are handled. | [bgp-rtr](https://github.com/Velstra/wren/blob/main/scripts/bgp-rtr-smoke.sh) |


### Operate sessions

A session keeps the routes it has yet to announce in a table with one entry per route. A route that changes again replaces its waiting entry, so a peer that is slow to read delays nobody else. A peer that takes no data for the hold time is reset.

Plan about 100–160 bytes of memory per route and peer for what each peer holds, so about 100 MB per peer with 1,000,000 routes. A peer that has fallen behind needs about 110 bytes more for each waiting route. The path attributes are stored once for all routes of an UPDATE and are shared between the peers. Measured on x86-64 with 200,000 and 1,000,000 IPv4 routes.

| Capability | What to verify | Lab |
| --- | --- | --- |
| <a id="connection-collision-detection-rfc-4271-68"></a>Connection collisions | Check which session remains when both neighbors initiate. | [bgp-collision](https://github.com/Velstra/wren/blob/main/scripts/bgp-collision-smoke.sh) |
| <a id="large-tables"></a>Large tables | Load 50,000 routes, changes included, past a peer that stops reading. Pass another number of routes to the script to test that. | [bgp-load](https://github.com/Velstra/wren/blob/main/scripts/bgp-load-smoke.sh) |
| <a id="ttl-security-gtsm-rfc-5082"></a>TTL security | Set the expected hop distance consistently on both peers. | [bgp-ttl-security](https://github.com/Velstra/wren/blob/main/scripts/bgp-ttl-security-smoke.sh) |
| <a id="tcp-md5-authentication-passwords-rfc-2385"></a>TCP-MD5 | Configure matching peer authentication on a supported Linux kernel. | [bgp-password-v6](https://github.com/Velstra/wren/blob/main/scripts/bgp-password-v6-smoke.sh) |
| <a id="tcp-ao-authentication-rfc-5925"></a>TCP-AO | Negotiate a session on a kernel with TCP-AO support. | [bgp-tcp-ao](https://github.com/Velstra/wren/blob/main/scripts/bgp-tcp-ao-smoke.sh) |
| <a id="maximum-prefix-limit-rfc-4486"></a>Maximum prefixes | Bound the number of prefixes accepted from one peer. | [bgp-max-prefix](https://github.com/Velstra/wren/blob/main/scripts/bgp-max-prefix-smoke.sh) |
| <a id="route-refresh-rfc-2918"></a>Route refresh | Request advertisements again over an established session. | [bgp-route-refresh](https://github.com/Velstra/wren/blob/main/scripts/bgp-route-refresh-smoke.sh) |
| <a id="graceful-restart-rfc-4724"></a><a id="helper-behaviour"></a>Graceful restart | Observe retained routes on a helper when its peer restarts. Wren retains the IPv4, IPv6 and VPN-IPv4 routes of each family the peer lists, and ends each family on its own End-of-RIB. EVPN routes are withdrawn at once. | [bgp-graceful-restart](https://github.com/Velstra/wren/blob/main/scripts/bgp-graceful-restart-smoke.sh) |
| <a id="error-handling-rfc-7606"></a>Malformed updates | Watch routes go when a peer replaces them with an UPDATE that cannot be used (RFC 7606). The session stays, unless it cannot be told which routes the UPDATE means. | [bgp-bad-update](https://github.com/Velstra/wren/blob/main/scripts/bgp-bad-update-smoke.sh) |

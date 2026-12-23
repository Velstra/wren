# Detect a failed routing peer with BFD {#bfd}

BFD can tell a routing protocol that its neighbor has failed before the protocol’s own hold timer expires. Check BFD and protocol state separately.

<a id="what-is-implemented"></a>

## Configure the first router {#configuration}

Router A enables BFD on a particular BGP neighbor. The lab uses permissive eBGP policy only inside its disposable namespaces. The BFD intervals are milliseconds; the BGP hold time is seconds.

```toml
router-id = "10.0.0.1"
[bfd]
min-tx      = 200
min-rx      = 200
detect-mult = 3
[bgp]
enabled             = true
local-as            = 65001
hold-time           = 180
ebgp-require-policy = false
[[bgp.neighbor]]
address   = "10.0.0.2"
remote-as = 65002
bfd       = true
```


## Observe the result {#operational-view}

```sh
bash scripts/bgp-bfd-smoke.sh
```

On a separate running instance, inspect the same state:

```sh
wren show bfd
wren show bgp neighbors
```

```mermaid
sequenceDiagram
  participant A as Router A
  participant B as Router B
  A->>B: BGP Established
  A->>B: BFD Up
  Note over B: B stops answering
  A->>A: no BFD packet for detect-mult × interval
  A->>A: BFD Down, BGP session torn down
  Note over A: hold timer (180 s) not needed
```

The fixture waits for BFD `Up` and BGP `Established`, then checks that loss of BFD tears down BGP before its 180-second hold timer. Detection depends on the negotiated intervals and multiplier.

A neighbor that takes BFD **administratively** down (`shutdown` on its BFD session) says nothing about the path. Wren shows the session `Down` with the reason `neighbor-down`, keeps the routing adjacency, and leaves failure detection to the protocol's own timers until BFD is back (RFC 5882 §4.2).

Wren tells its peer the same when it removes a session that is up while the protocol keeps running, for example because no RIP route uses the gateway any more. It sends three packets with the state `AdminDown`. When Wren itself stops, it sends nothing, and the peer detects a failure.

That silence is on purpose. With `AdminDown` at a stop, a peer with OSPFv2 graceful restart would keep the routes until its dead interval ends: if Wren did not come back, traffic was lost for about 37 seconds in our tests with FRR, and for less than one second without it. BGP and RIP tell the neighbor themselves within milliseconds, so they gain nothing.

[Lab source](https://github.com/Velstra/wren/blob/main/scripts/bgp-bfd-smoke.sh).

## Packets from beyond the link {#single-hop}

Wren runs single-hop BFD only. It discards a Control packet unless both hold (RFC 5881 §5 and §9), with or without authentication:

- It arrived with a TTL or Hop Limit of 255. Every router on the way lowers the value, so 255 proves that the packet was sent on the link.
- It arrived on the interface whose connected prefix holds the peer. Only prefixes in the peer's VRF count, so another VRF may reuse the address. A peer on no connected prefix, such as a loopback address or an unnumbered link, is checked by TTL alone. Do not peer with such an address if it lies inside the connected prefix of some other interface in the VRF: its packets are then expected there and discarded.

Discarded packets never touch the session. `show bfd` ends with their number once there are any, and the log mentions them at most once a minute:

```text
discarded packets: 20 with a TTL other than 255, 10 on another interface
```

Multihop BFD (RFC 5883) is not implemented, and no lower minimum TTL can be configured. With `bfd = true` on a BGP neighbor behind another router, the session stays down and BGP relies on its hold timer. Wren warns at startup if `ebgp-multihop` or `ttl-security` on that neighbor allows more than one hop.

The [receive check test](https://github.com/Velstra/wren/blob/main/scripts/bfd-ttl-smoke.sh) sends forged packets at a running session.

## Sessions in a VRF {#vrf}

A protocol with `vrf` set runs its BFD sessions in that VRF, on sockets of their own bound to the VRF device; `net.ipv4.udp_l3mdev_accept` is not needed. A session to a link-local address belongs to the VRF of its interface, whatever the protocol is configured for. The same peer address in two VRFs is two sessions, told apart by the `table` column of `show bfd`, the VRF's routing table.

A session is listed from the start, even if the VRF or a route to the peer does not exist yet. Wren logs `BFD cannot send to the peer yet` with the reason, once, and keeps trying.

If Wren itself runs in a VRF (`ip vrf exec`), that VRF is its default one. A peer that is configured in the default VRF but reached through a route leaked from another one needs `net.ipv4.udp_l3mdev_accept=1`, and works only while Wren has no session configured in that other VRF.

The [VRF test](https://github.com/Velstra/wren/blob/main/scripts/bfd-vrf-smoke.sh) runs sessions to one address in two VRFs, and one over a link-local address.

<a id="per-neighbour-keys"></a>
<a id="echo-rfc-5880-64"></a>

## Authentication and echo {#authentication-rfc-5880-67}

Set `auth-type` and `auth-key` in `[bfd]` for all sessions, or `bfd-auth-type` and `bfd-auth-key` on a BGP neighbor for its own. The types are `simple`, `keyed-md5`, `meticulous-md5`, `keyed-sha1` and `meticulous-sha1`. Wren refuses a configuration with an unknown type, an empty or missing key, or a key without a type; it does not run without authentication instead.

The [per-session authentication test](https://github.com/Velstra/wren/blob/main/scripts/bfd-auth-per-session-smoke.sh) configures peers independently. To check packet return on the data path, start with the [IPv4 echo](https://github.com/Velstra/wren/blob/main/scripts/bfd-echo-smoke.sh) or [IPv6 echo](https://github.com/Velstra/wren/blob/main/scripts/bfd-echo-v6-smoke.sh) example.

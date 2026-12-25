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

Wren tells its peer the same when it removes a session that is up while the protocol keeps running, for example because no RIP route uses the gateway any more or a reload turned `bfd` off for a BGP neighbor. It sends three packets with the state `AdminDown`. When Wren itself stops, it sends nothing, and the peer detects a failure.

That silence is on purpose. With `AdminDown` at a stop, a peer with OSPFv2 graceful restart would keep the routes until its dead interval ends: if Wren did not come back, traffic was lost for about 37 seconds in our tests with FRR, and for less than one second without it. BGP and RIP tell the neighbor themselves within milliseconds, so they gain nothing.

[Lab source](https://github.com/Velstra/wren/blob/main/scripts/bgp-bfd-smoke.sh).

## Packets from beyond the link {#single-hop}

A session with a neighbor on the same link is a single-hop session. Wren discards a Control packet for it unless both hold (RFC 5881 §5 and §9), with or without authentication:

- It arrived with a TTL or Hop Limit of 255. Every router on the way lowers the value, so 255 proves that the packet was sent on the link.
- It arrived on the interface whose connected prefix holds the peer. Only prefixes in the peer's VRF count, so another VRF may reuse the address. A peer on no connected prefix, such as a loopback address or an unnumbered link, is checked by TTL alone. Do not peer with such an address if it lies inside the connected prefix of some other interface in the VRF: its packets are then expected there and discarded.

Discarded packets never touch the session. `show bfd` ends with their number once there are any, and the log mentions them at most once a minute:

```text
discarded packets: 20 with a TTL other than 255, 10 on another interface
```

The [receive check test](https://github.com/Velstra/wren/blob/main/scripts/bfd-ttl-smoke.sh) sends forged packets at a running session.

## Neighbors behind another router {#multihop}

A BGP neighbor that is not on the link gets a multihop session (RFC 5883). `bfd = true` is all it takes for iBGP between loopback addresses, and for an eBGP neighbor with `ebgp-multihop` or `ttl-security`:

```toml
[bfd.multihop]
min-tx      = 1000          # milliseconds; these are the defaults
min-rx      = 1000
detect-mult = 3
[[bgp.neighbor]]
address           = "10.255.0.2"
remote-as         = 65001
update-source     = "10.255.0.1"
bfd               = true
bfd-min-ttl       = 253     # at most two routers in between
bfd-auth-type     = "meticulous-sha1"
bfd-auth-key-id   = 1
bfd-auth-key      = "a long shared secret"
```

Set a key on both ends, as here. Without one, whoever can send packets with the neighbor's address can take the session down, and BGP with it. BFD is made that way: a packet that says `Down` need not name the session (RFC 5880 §6.8.6). `bfd-min-ttl` only keeps out senders that are too far away. Wren logs a warning, once per neighbor, for a multihop session without a key.

Multihop packets go to UDP port 4784 instead of 3784, so firewalls on the way must let that port through.

### Which kind a neighbor gets {#multihop-kind}

Both ends must run the same kind of session, or neither comes up. BGP does not wait for BFD, so it keeps running on its hold timer alone. The sign of it is a session that stays `Down` in `show bfd` while the BGP neighbor is Established. Wren decides like this:

| Neighbor | Session |
| --- | --- |
| Link-local address | single-hop |
| iBGP, on a connected network of the VRF | single-hop |
| iBGP, on no connected network | multihop |
| eBGP without `ebgp-multihop` or `ttl-security`, or with 1 | single-hop |
| eBGP with either above 1, on a connected network | single-hop |
| eBGP with either above 1, on no connected network | multihop |

`bfd-multihop = true` or `false` on the neighbor overrides the table. The other end may decide differently in these cases:

- **BIRD** runs multihop BFD for every iBGP session unless the protocol says `direct`, and for every session with `multihop`. If such a neighbor is on a connected network, set `bfd-multihop = true` in Wren, or `direct` in BIRD.
- **FRR** decides as Wren does for iBGP. For eBGP it runs multihop BFD whenever `ebgp-multihop` or `ttl-security hops` allows more than one hop, even on a connected network. Set `bfd-multihop = true` for such a neighbor.
- **Wren 0.6 and older** has single-hop BFD only. Upgrade both ends together. Between loopback addresses at the two ends of one link, `bfd-multihop = false` on the upgraded router keeps BFD up until the other one follows, but only if the routes to these addresses have a preferred source (`src`). Routes from Wren have none. For a neighbor behind another router the setting does not help.

While a session is Up it keeps its kind, whatever happens to routes and addresses. Once it is not, Wren looks again with every packet it sends. Without a route or a local address for a multihop session it tries again after one, two, and then every four seconds.

`show bfd` has the kind in the column `hops`, and the local address in `local`. `auth` tells whether a key protects the session, and `min-ttl` how low the TTL of its packets may be: `1` on a multihop session is no limit.

### What a multihop session accepts {#multihop-checks}

A multihop packet can come from anywhere, so the interface says nothing about it. Wren discards it unless all of these hold:

- It came from the neighbor's address, in the neighbor's VRF.
- It was sent to the local address of the session. That is `update-source`, or without it the address the BGP session uses. Several neighbors can have the same address if their sessions use different local ones.
- Its TTL or Hop Limit is at least `bfd-min-ttl`. A neighbor sends with 255, and every router lowers that by one: 256 − N allows N hops, which is N − 1 routers in between. The default is what `ttl-security` allows, or 1 without it, which is no limit. A single-hop session does not use it, as it always requires 255; Wren logs a warning if it is set for one.

The limit works only with a neighbor that sends with 255, as Wren and FRR do. BIRD uses the system's default, usually 64: leave the limit out for it.

`show bfd` counts the discarded packets:

```text
discarded multihop packets: 20 below the minimum TTL, 0 to another local address
```

Neither the addresses nor the TTL prove who sent a packet. RFC 5883 therefore recommends authentication for multihop sessions (§6) and strongly encourages it as the distance grows (§8); see [below](#authentication-rfc-5880-67).

Echo is not used on multihop sessions (RFC 5883 §3).

### When the way changes {#multihop-reroute}

A multihop session watches whether the neighbor can be reached, not one link. If the network finds another way before the detection time is over, the session stays Up and BGP does not notice. The default of 3 × 1000 ms leaves an IGP time for that. With shorter intervals, a session can go Down for a failure the IGP repairs a moment later.

The [multihop test](https://github.com/Velstra/wren/blob/main/scripts/bfd-multihop-smoke.sh) has two routers in between. It fails one, sends forged packets, reloads the limit, turns BFD off for a neighbor, and then cuts both ways. With the argument `vrf` one end runs in a VRF.

## Reload {#reload}

A reload (`SIGHUP`) applies `bfd`, `bfd-multihop`, `bfd-min-ttl` and the `bfd-auth-…` keys of BGP neighbors. A new `bfd-min-ttl` takes effect without interrupting the session. A changed key starts the session over, and so does a change of its kind. The neighbor is told with the old key that the old session ends, so BGP stays up; without BFD, until the neighbor has the new key too. The sessions of all other neighbors are left alone.

Timing and the global key, in `[bfd]` and `[bfd.multihop]`, are read when BFD starts.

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

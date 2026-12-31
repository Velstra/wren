//! The IS-IS shortest-path-first calculation (ISO/IEC 10589 §7.2, the Decision
//! Process) — a pure Dijkstra over one level's [`Lsdb`].
//!
//! IS-IS, like OSPFv3, runs its SPF over an **address-free graph**: the vertices
//! are *nodes* named by a 7-byte ID (a 6-byte System ID plus a one-byte pseudonode
//! number), and addressing is attached afterwards from TLVs. The shape mirrors the
//! OSPF crates, with the IS-IS specifics folded in:
//!
//! * **Vertices are nodes, edges come from Extended IS Reachability** (TLV 22). A
//!   real router has pseudonode 0; a LAN is represented by a **pseudonode** (the
//!   DIS's pseudonode LSP), exactly the role OSPF's transit-network vertex plays —
//!   members point at the pseudonode at the interface metric, and the pseudonode
//!   points back at every member at metric 0. Each edge is kept only if the
//!   neighbour advertises a link *back* (the IS-IS two-way check), so a
//!   half-converged database never poisons the tree. An LSP whose Remaining
//!   Lifetime has reached zero (a purge) is treated as absent.
//! * **The overload bit means "do not transit me."** A node that sets the LSP
//!   Database Overload bit still has its own prefixes reached, but the SPF never
//!   routes *through* it — its IS-reachability edges are dropped (ISO 10589 §7.2,
//!   the overload condition).
//! * **Prefixes are attached afterwards**, dual-stack: every settled node
//!   contributes its Extended IP Reachability (TLV 135, IPv4) and IPv6 Reachability
//!   (TLV 236) prefixes at `node_distance + prefix_metric`.
//! * **The attached bit draws a default route** (ISO 10589 §7.2.9, RFC 1195 §3.2).
//!   When the SPF is run for **Level 1**, every reachable router that set the ATT
//!   bit in its LSP yields a default route (`0.0.0.0/0` and/or `::/0`, per the
//!   address families it supports). Whether to use it depends on this router's own
//!   attachment, which the Level 1 database does not tell, so these routes are kept
//!   apart in [`SpfResult::attached_defaults`].
//!
//! **Next hops are adjacencies, not addresses.** The first hop of a path is one of
//! the root's own adjacencies ([`FirstHop`]), handed in by the caller with the
//! outgoing interface and the addresses the neighbour announced in its Hellos on
//! that interface. The interface addresses in an LSP (TLV 132, 232) are those of
//! the whole system, a loopback or the far side of another link included, and must
//! not be used: most of them are not on the link (RFC 5308 §3 even keeps the
//! link-local addresses, the IPv6 next hops, out of LSPs). A path whose first hop
//! has no address of a prefix's family gives no route for that prefix.
//!
//! This is the pure core: it reads an [`Lsdb`] and returns [`wren_core::Route`]s,
//! with no sockets and no clock, so it is fully unit-testable from a hand-built
//! database.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use wren_core::{NextHop, Prefix, Protocol, Route};

use crate::lsdb::Lsdb;
use crate::pdu::Lsp;
use crate::tlv::Tlv;
use crate::{IsLevel, SystemId, NLPID_IPV4, NLPID_IPV6};

/// The maximum wide (Extended IS Reachability) metric, 2^24 - 1. RFC 5305 §3
/// reserves it as a "do not use for transit" marker: a link advertised with this
/// metric is drained (maintenance) and MUST be excluded from the SPF, even though
/// the adjacency still exists in the LSP.
const MAX_LINK_METRIC: u32 = 0x00ff_ffff;

/// A node of the shortest-path graph: a 6-byte System ID plus a one-byte
/// pseudonode number (0 for a real router, non-zero for a LAN's pseudonode).
pub type NodeId = [u8; 7];

/// Build the 7-byte node ID of a router or pseudonode.
fn node_of(sys: SystemId, pseudonode: u8) -> NodeId {
    let mut n = [0u8; 7];
    n[..6].copy_from_slice(&sys.0);
    n[6] = pseudonode;
    n
}

/// The System ID part of a node ID.
fn sys_of(node: NodeId) -> SystemId {
    let mut s = [0u8; 6];
    s.copy_from_slice(&node[..6]);
    SystemId(s)
}

/// Whether a node ID names a pseudonode (a LAN) rather than a real router.
fn is_pseudonode(node: NodeId) -> bool {
    node[6] != 0
}

/// What is known about a settled (or candidate) vertex: its distance from the
/// root and the first hops that lead to it.
#[derive(Clone, Debug, Default)]
struct VertexInfo {
    dist: u32,
    /// Indices into [`Spf::first_hops`]. Empty for the root, for a LAN the root is
    /// on, and for a node behind a first hop the root has no adjacency with.
    hops: Vec<usize>,
    /// Whether this is the pseudonode of a LAN the root itself is on, so that the
    /// first hop is still to be chosen among the members.
    on_link: bool,
}

/// One adjacency of the root, as a possible first hop of a path.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct FirstHop {
    /// The neighbour.
    pub neighbor: SystemId,
    /// The pseudonode of the LAN the adjacency is on; `None` on a point-to-point
    /// link.
    pub lan: Option<NodeId>,
    /// The outgoing interface.
    pub iface: String,
    /// The neighbour's IPv4 address on that interface, from its Hellos.
    pub v4: Option<Ipv4Addr>,
    /// Whether `v4` is on no network of ours there: an unnumbered link.
    pub v4_onlink: bool,
    /// The neighbour's IPv6 address on that interface, from its Hellos (normally
    /// link-local).
    pub v6: Option<Ipv6Addr>,
}

/// One destination produced by the SPF.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SpfRoute {
    /// The destination prefix.
    pub prefix: Prefix,
    /// The total IS-IS metric from the root.
    pub cost: u32,
    /// Whether the prefix came down from a higher level (the up/down bit, RFC 5302
    /// §2). It must not go up again, and comes after any other path to the prefix.
    pub down: bool,
    /// Whether the root advertises the prefix itself.
    pub own: bool,
    /// The next hops, each with its gateway and interface. Empty for a prefix of the
    /// root's own, and where no neighbour on the path has a usable address. The latter
    /// still is the path, and a worse one of the other level must not replace it.
    pub nexthops: Vec<NextHop>,
}

impl SpfRoute {
    /// Convert into a [`wren_core::Route`] tagged [`Protocol::Isis`], with the cost
    /// as the metric; `None` without a next hop.
    pub fn to_route(&self) -> Option<Route> {
        (!self.nexthops.is_empty()).then(|| {
            Route::new(
                self.prefix,
                Protocol::Isis,
                self.nexthops.clone(),
                self.cost,
            )
        })
    }
}

/// The result of an SPF run over one level's database.
#[derive(Clone, Default, Debug)]
pub struct SpfResult {
    /// The routes, in prefix order.
    pub routes: Vec<SpfRoute>,
    /// The distance to every reachable node (the root included, at cost 0). The
    /// inter-level (L1↔L2) leaking stage reads this to find the cost to a node.
    pub nodes: BTreeMap<NodeId, u32>,
    /// The default routes towards the nearest attached routers (Level 1 only), in
    /// prefix order. For a router that is not attached itself, and only where no
    /// advertised default route exists.
    pub attached_defaults: Vec<SpfRoute>,
}

/// Run the SPF over `db` (one level's database) rooted at `root`, for `level`
/// (which decides whether the attached-bit default routes are generated — Level 1
/// only). `first_hops` are the root's Up adjacencies at that level. Returns the
/// routes and the per-node distances.
pub fn compute(db: &Lsdb, root: SystemId, level: IsLevel, first_hops: &[FirstHop]) -> SpfResult {
    Spf {
        db,
        root: node_of(root, 0),
        level,
        first_hops,
    }
    .run()
}

struct Spf<'a> {
    db: &'a Lsdb,
    root: NodeId,
    level: IsLevel,
    first_hops: &'a [FirstHop],
}

impl Spf<'_> {
    fn run(&self) -> SpfResult {
        let mut tree: BTreeMap<NodeId, VertexInfo> = BTreeMap::new();
        let mut cand: BTreeMap<NodeId, VertexInfo> = BTreeMap::new();

        tree.insert(self.root, VertexInfo::default());
        let mut current = self.root;

        loop {
            let cur = tree.get(&current).cloned().expect("current is settled");
            for (w, cost) in self.neighbors(current) {
                if tree.contains_key(&w) {
                    continue;
                }
                let dist = cur.dist.saturating_add(cost);
                let (hops, on_link) = self.hops_to(current, &cur, w);
                let new = VertexInfo {
                    dist,
                    hops,
                    on_link,
                };
                match cand.get_mut(&w) {
                    None => {
                        cand.insert(w, new);
                    }
                    Some(existing) if dist < existing.dist => *existing = new,
                    Some(existing) if dist == existing.dist => {
                        merge(&mut existing.hops, &new.hops);
                        existing.on_link |= on_link;
                    }
                    Some(_) => {}
                }
            }

            // Settle the nearest candidate. On a tie a pseudonode goes first (ISO
            // 10589 §C.2.4): its members are no farther away than it is, so a member
            // settled before it would miss the paths over that LAN. Then by node ID,
            // for determinism.
            let next = cand
                .iter()
                .min_by_key(|(v, info)| (info.dist, !is_pseudonode(**v), **v))
                .map(|(v, _)| *v);
            let Some(w) = next else { break };
            let info = cand.remove(&w).expect("just selected");
            tree.insert(w, info);
            current = w;
        }

        self.harvest(&tree)
    }

    /// The neighbours of `node`: its Extended IS Reachability entries whose target
    /// is alive and advertises a link back (the two-way check). A non-root node
    /// that has the overload bit set is not transited, so it contributes no edges.
    fn neighbors(&self, node: NodeId) -> Vec<(NodeId, u32)> {
        if node != self.root && self.overloaded(node) {
            return Vec::new();
        }
        let mut out = Vec::new();
        for (w, metric) in self.is_reach(node) {
            // RFC 5305 §3: a link at the maximum wide metric is a drained
            // "do not use for transit" link — excluded from the SPF (the adjacency
            // still exists for the two-way check in `has_reach_to`, so a normal
            // reverse edge over the same link is unaffected).
            if metric == MAX_LINK_METRIC {
                continue;
            }
            if self.node_alive(w) && self.has_reach_to(w, node) {
                out.push((w, metric));
            }
        }
        out
    }

    /// The first hops towards `w`, reached from `cur`, and whether `w` is a LAN the
    /// root is on. They are the parent's, except where the path only now leaves the
    /// root: over a point-to-point link, or over a LAN to one of its members.
    fn hops_to(&self, current: NodeId, cur: &VertexInfo, w: NodeId) -> (Vec<usize>, bool) {
        if current == self.root {
            if is_pseudonode(w) {
                return (Vec::new(), true);
            }
            return (self.adjacencies(None, w), false);
        }
        let mut hops = cur.hops.clone();
        if cur.on_link {
            merge(&mut hops, &self.adjacencies(Some(current), w));
        }
        (hops, false)
    }

    /// The root's adjacencies with router `w` on `lan`, or on its point-to-point
    /// links.
    fn adjacencies(&self, lan: Option<NodeId>, w: NodeId) -> Vec<usize> {
        self.first_hops
            .iter()
            .enumerate()
            .filter(|(_, h)| h.lan == lan && node_of(h.neighbor, 0) == w)
            .map(|(i, _)| i)
            .collect()
    }

    /// The next hops for one address family over the given first hops; those
    /// without an address of the family are left out.
    fn nexthops(&self, hops: &[usize], ipv4: bool) -> Vec<NextHop> {
        let mut out = Vec::new();
        for h in hops.iter().map(|&i| &self.first_hops[i]) {
            let (gateway, onlink) = if ipv4 {
                (h.v4.map(IpAddr::V4), h.v4_onlink)
            } else {
                (h.v6.map(IpAddr::V6), false)
            };
            // A neighbour on two pseudonodes of one LAN is still one next hop.
            merge(
                &mut out,
                gateway
                    .map(|gateway| NextHop {
                        gateway: Some(gateway),
                        iface: Some(h.iface.clone()),
                        weight: 1,
                        onlink,
                    })
                    .as_slice(),
            );
        }
        out
    }

    /// Build the route set from the settled tree: every node's dual-stack IP
    /// reachability, plus (for Level 1) the attached-bit default routes.
    fn harvest(&self, tree: &BTreeMap<NodeId, VertexInfo>) -> SpfResult {
        let mut routes = RouteTable::default();
        let mut defaults = RouteTable::default();
        let mut nodes = BTreeMap::new();

        for (node, info) in tree {
            nodes.insert(*node, info.dist);
            let own = *node == self.root;
            let v4 = self.nexthops(&info.hops, true);
            let v6 = self.nexthops(&info.hops, false);

            for tlv in self.fragments(*node).flat_map(|frag| &frag.tlvs) {
                match tlv {
                    Tlv::ExtendedIpReachability(reaches) => {
                        for r in reaches {
                            if let Ok(prefix) = Prefix::new(IpAddr::V4(r.prefix), r.prefix_len) {
                                let cost = info.dist.saturating_add(r.metric);
                                routes.add((prefix, r.up_down), cost, &v4, own);
                            }
                        }
                    }
                    Tlv::Ipv6Reachability(reaches) => {
                        for r in reaches {
                            if let Ok(prefix) = Prefix::new(IpAddr::V6(r.prefix), r.prefix_len) {
                                let cost = info.dist.saturating_add(r.metric);
                                routes.add((prefix, r.up_down), cost, &v6, own);
                            }
                        }
                    }
                    _ => {}
                }
            }

            if self.level == IsLevel::L1 && !own && self.attached(*node) {
                // It leads to level 2, so level 2 has no use for it.
                if self.supports(*node, NLPID_IPV4) {
                    defaults.add((default_v4(), true), info.dist, &v4, false);
                }
                if self.supports(*node, NLPID_IPV6) {
                    defaults.add((default_v6(), true), info.dist, &v6, false);
                }
            }
        }

        SpfResult {
            routes: routes.finish(),
            nodes,
            attached_defaults: defaults.finish(),
        }
    }

    // --- LSDB lookups ------------------------------------------------------

    /// The alive (non-purged) LSP fragments that make up `node`'s link state.
    fn fragments(&self, node: NodeId) -> impl Iterator<Item = &Lsp> {
        let sys = sys_of(node);
        let pn = node[6];
        self.db.iter().filter(move |l| {
            l.lsp_id.system_id == sys && l.lsp_id.pseudonode == pn && l.remaining_lifetime > 0
        })
    }

    /// Whether `node` has an alive fragment zero. Without it, the others do not count
    /// (ISO 10589 §7.2.5): the overload bit is not known.
    fn node_alive(&self, node: NodeId) -> bool {
        self.fragment_zero(node).is_some()
    }

    /// `node`'s Extended IS Reachability edges: `(neighbour node ID, metric)`.
    fn is_reach(&self, node: NodeId) -> Vec<(NodeId, u32)> {
        let mut out = Vec::new();
        for frag in self.fragments(node) {
            for tlv in &frag.tlvs {
                if let Tlv::ExtendedIsReachability(reaches) = tlv {
                    for r in reaches {
                        out.push((r.neighbor_id, r.metric));
                    }
                }
            }
        }
        out
    }

    /// Whether `from` advertises an IS-reachability edge back to `to`.
    fn has_reach_to(&self, from: NodeId, to: NodeId) -> bool {
        self.is_reach(from).iter().any(|(w, _)| *w == to)
    }

    /// The fragment-0 LSP of a node, where the overload and attached flags live.
    fn fragment_zero(&self, node: NodeId) -> Option<&Lsp> {
        self.fragments(node).find(|l| l.lsp_id.fragment == 0)
    }

    /// Whether `node` has the LSP Database Overload bit set (do not transit it).
    fn overloaded(&self, node: NodeId) -> bool {
        self.fragment_zero(node).is_some_and(|l| l.overload)
    }

    /// Whether `node` set the attached bit (it can reach the L2 backbone).
    fn attached(&self, node: NodeId) -> bool {
        self.fragment_zero(node).is_some_and(|l| l.attached != 0)
    }

    /// Whether `node` advertises support for an NLPID (IPv4 `0xCC` / IPv6 `0x8E`).
    fn supports(&self, node: NodeId, nlpid: u8) -> bool {
        self.fragments(node).any(|frag| {
            frag.tlvs
                .iter()
                .any(|tlv| matches!(tlv, Tlv::ProtocolsSupported(ids) if ids.contains(&nlpid)))
        })
    }
}

/// The IPv4 default prefix `0.0.0.0/0`.
fn default_v4() -> Prefix {
    Prefix::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0).expect("valid default")
}

/// The IPv6 default prefix `::/0`.
fn default_v6() -> Prefix {
    Prefix::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0).expect("valid default")
}

/// The routes by prefix while they are collected.
#[derive(Default)]
struct RouteTable(BTreeMap<Prefix, SpfRoute>);

impl RouteTable {
    /// Insert or fold a route in: a strictly lower cost replaces, an equal cost
    /// merges next hops (ECMP), a higher cost is dropped. Before the cost comes the
    /// up/down bit: a prefix that came down a level loses to any other. A route
    /// without a usable next hop takes part like any other: a longer path in its place
    /// could lead through a router that sends the packets straight back here.
    fn add(&mut self, (prefix, down): (Prefix, bool), cost: u32, nexthops: &[NextHop], own: bool) {
        let new = SpfRoute {
            prefix,
            cost,
            down,
            own,
            nexthops: nexthops.to_vec(),
        };
        let rank = (down, cost);
        match self.0.get_mut(&prefix) {
            None => {
                self.0.insert(prefix, new);
            }
            Some(existing) if rank < (existing.down, existing.cost) => *existing = new,
            Some(existing) if rank == (existing.down, existing.cost) => {
                merge(&mut existing.nexthops, nexthops);
                existing.own |= own;
            }
            Some(_) => {}
        }
    }

    /// The routes in prefix order.
    fn finish(self) -> Vec<SpfRoute> {
        self.0.into_values().collect()
    }
}

/// Union `extra` into `into`, preserving order and dropping duplicates.
fn merge<T: Clone + PartialEq>(into: &mut Vec<T>, extra: &[T]) {
    for g in extra {
        if !into.contains(g) {
            into.push(g.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pdu::Lsp;
    use crate::tlv::{ExtIpReach, ExtIsReach, Ipv6Reach, Tlv};
    use crate::{IsLevel, LspId, SystemId};

    fn sid(n: u8) -> SystemId {
        SystemId::new([n, n, n, n, n, n])
    }

    fn nid(n: u8, pn: u8) -> NodeId {
        node_of(sid(n), pn)
    }

    /// Build one LSP fragment.
    fn lsp(sys: SystemId, pn: u8, frag: u8, tlvs: Vec<Tlv>) -> Lsp {
        Lsp {
            level: IsLevel::L1,
            remaining_lifetime: 1000,
            lsp_id: LspId::new(sys, pn, frag),
            sequence_number: 1,
            checksum: 0,
            partition: false,
            attached: 0,
            overload: false,
            is_type: IsLevel::L1,
            tlvs,
        }
    }

    fn is_reach(neighbor: NodeId, metric: u32) -> ExtIsReach {
        ExtIsReach {
            neighbor_id: neighbor,
            metric,
            sub_tlvs: vec![],
        }
    }

    fn ip4(net: [u8; 4], len: u8, metric: u32) -> Tlv {
        Tlv::ExtendedIpReachability(vec![ExtIpReach {
            metric,
            up_down: false,
            prefix_len: len,
            prefix: Ipv4Addr::from(net),
            sub_tlvs: None,
        }])
    }

    fn iface4(a: [u8; 4]) -> Tlv {
        Tlv::Ipv4InterfaceAddresses(vec![Ipv4Addr::from(a)])
    }

    /// The address the tests give router `n` on a link; its LSPs carry another one.
    fn on_link4(n: u8) -> Ipv4Addr {
        Ipv4Addr::new(10, 0, 0, n)
    }

    fn on_link6(n: u8) -> Ipv6Addr {
        Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, u16::from(n))
    }

    /// A dual-stack adjacency with router `n`.
    fn hop(n: u8, lan: Option<NodeId>, iface: &str) -> FirstHop {
        FirstHop {
            neighbor: sid(n),
            lan,
            iface: iface.into(),
            v4: Some(on_link4(n)),
            v4_onlink: false,
            v6: Some(on_link6(n)),
        }
    }

    fn via4(n: u8, iface: &str) -> NextHop {
        NextHop {
            gateway: Some(IpAddr::V4(on_link4(n))),
            iface: Some(iface.into()),
            weight: 1,
            onlink: false,
        }
    }

    fn via6(n: u8, iface: &str) -> NextHop {
        NextHop {
            gateway: Some(IpAddr::V6(on_link6(n))),
            ..via4(n, iface)
        }
    }

    fn ip6(net: [u16; 3], metric: u32) -> Tlv {
        Tlv::Ipv6Reachability(vec![Ipv6Reach {
            metric,
            up_down: false,
            external: false,
            prefix_len: 64,
            prefix: Ipv6Addr::new(net[0], net[1], net[2], 0, 0, 0, 0, 0),
            sub_tlvs: None,
        }])
    }

    /// Router `n` with these IS neighbours, `192.168.n.0/24` and
    /// `2001:db8:n::/64` at metric 1, and interface addresses in its LSP that are
    /// not on any link of the root.
    fn router(n: u8, neighbors: &[(NodeId, u32)]) -> Lsp {
        lsp(
            sid(n),
            0,
            0,
            vec![
                Tlv::ExtendedIsReachability(
                    neighbors.iter().map(|(id, m)| is_reach(*id, *m)).collect(),
                ),
                Tlv::ProtocolsSupported(vec![NLPID_IPV4, NLPID_IPV6]),
                ip4([192, 168, n, 0], 24, 1),
                ip6([0x2001, 0xdb8, u16::from(n)], 1),
                Tlv::Ipv4InterfaceAddresses(vec![
                    Ipv4Addr::new(10, 255, 0, n),
                    Ipv4Addr::new(10, 0, 99, n),
                ]),
                Tlv::Ipv6InterfaceAddresses(vec![Ipv6Addr::new(
                    0x2001,
                    0xdb8,
                    0xff,
                    0,
                    0,
                    0,
                    0,
                    n.into(),
                )]),
            ],
        )
    }

    fn pseudonode(dis: u8, pn: u8, members: &[u8]) -> Lsp {
        let reach = members.iter().map(|n| is_reach(nid(*n, 0), 0)).collect();
        lsp(sid(dis), pn, 0, vec![Tlv::ExtendedIsReachability(reach)])
    }

    fn database(lsps: Vec<Lsp>) -> Lsdb {
        let mut db = Lsdb::new();
        for l in lsps {
            db.install(l);
        }
        db
    }

    /// Whether there is a route to install.
    fn has(res: &SpfResult, prefix: &str) -> bool {
        let mut routes = res.routes.iter().filter_map(SpfRoute::to_route);
        routes.any(|r| r.prefix.to_string() == prefix)
    }

    #[test]
    fn next_hops_come_from_the_adjacency_not_from_the_lsp() {
        // R1 -- R2 -- R3; every LSP carries only addresses R1 cannot reach.
        let db = database(vec![
            router(1, &[(nid(2, 0), 10)]),
            router(2, &[(nid(1, 0), 10), (nid(3, 0), 10)]),
            router(3, &[(nid(2, 0), 10)]),
        ]);
        let res = compute(&db, sid(1), IsLevel::L2, &[hop(2, None, "eth0")]);
        for n in [2, 3] {
            let v4 = find(&res, &format!("192.168.{n}.0/24"));
            assert_eq!(v4.nexthops, vec![via4(2, "eth0")]);
            let v6 = find(&res, &format!("2001:db8:{n}::/64"));
            assert_eq!(v6.nexthops, vec![via6(2, "eth0")]);
        }
    }

    #[test]
    fn parallel_links_to_one_neighbour_are_ecmp() {
        let db = database(vec![
            router(1, &[(nid(2, 0), 10), (nid(2, 0), 10)]),
            router(2, &[(nid(1, 0), 10), (nid(1, 0), 10), (nid(3, 0), 10)]),
            router(3, &[(nid(2, 0), 10)]),
        ]);
        let hops = [hop(2, None, "eth0"), hop(2, None, "eth1")];
        let both = vec![via4(2, "eth0"), via4(2, "eth1")];
        let res = compute(&db, sid(1), IsLevel::L2, &hops);
        assert_eq!(find(&res, "192.168.2.0/24").nexthops, both);
        assert_eq!(find(&res, "192.168.3.0/24").nexthops, both);
        // One of the adjacencies is gone: only the other link is used, even while
        // the LSPs still list both.
        let res = compute(&db, sid(1), IsLevel::L2, &hops[1..]);
        assert_eq!(find(&res, "192.168.3.0/24").nexthops, both[1..]);
    }

    #[test]
    fn a_lan_member_is_reached_over_that_lan() {
        // R1, R2 and R3 on LAN A (DIS R2), R1 and R2 also on LAN B (DIS R1). R4 is
        // behind R3.
        let (a, b) = (nid(2, 1), nid(1, 2));
        let db = database(vec![
            router(1, &[(a, 10), (b, 10)]),
            router(2, &[(a, 10), (b, 10)]),
            router(3, &[(a, 10), (nid(4, 0), 10)]),
            router(4, &[(nid(3, 0), 10)]),
            pseudonode(2, 1, &[1, 2, 3]),
            pseudonode(1, 2, &[1, 2]),
        ]);
        let hops = [
            hop(2, Some(a), "eth0"),
            hop(3, Some(a), "eth0"),
            hop(2, Some(b), "eth1"),
        ];
        let res = compute(&db, sid(1), IsLevel::L2, &hops);
        let mut two = find(&res, "192.168.2.0/24").nexthops.clone();
        two.sort_by(|x, y| x.iface.cmp(&y.iface));
        assert_eq!(two, vec![via4(2, "eth0"), via4(2, "eth1")]);
        for n in [3, 4] {
            let far = find(&res, &format!("192.168.{n}.0/24"));
            assert_eq!(far.nexthops, vec![via4(3, "eth0")]);
        }
    }

    #[test]
    fn a_neighbour_on_an_unnumbered_link_is_an_onlink_next_hop() {
        let db = database(vec![
            router(1, &[(nid(2, 0), 10)]),
            router(2, &[(nid(1, 0), 10)]),
        ]);
        let mut hops = [hop(2, None, "eth0")];
        for onlink in [false, true] {
            hops[0].v4_onlink = onlink;
            let res = compute(&db, sid(1), IsLevel::L1, &hops);
            let far = res.routes.iter().filter(|r| !r.nexthops.is_empty());
            let mut families = [false; 2];
            for route in far {
                let v4 = route.prefix.is_ipv4();
                families[usize::from(v4)] = true;
                assert!(route.nexthops.iter().all(|h| h.onlink == (v4 && onlink)));
            }
            assert!(families[1]);
        }
    }

    #[test]
    fn a_prefix_that_came_down_a_level_loses_to_any_other() {
        // R2 and R3 both have 10.9.0.0/16: R2 from level 2, at a much lower metric.
        let with = |n: u8, metric, up_down| {
            let mut l = router(n, &[(nid(1, 0), 10)]);
            l.tlvs.push(Tlv::ExtendedIpReachability(vec![ExtIpReach {
                metric,
                up_down,
                prefix_len: 16,
                prefix: Ipv4Addr::new(10, 9, 0, 0),
                sub_tlvs: None,
            }]));
            l
        };
        let hops = [hop(2, None, "eth0"), hop(3, None, "eth1")];
        let root = router(1, &[(nid(2, 0), 10), (nid(3, 0), 10)]);
        let db = database(vec![root.clone(), with(2, 1, true), with(3, 500, false)]);
        let res = compute(&db, sid(1), IsLevel::L1, &hops);
        let best = find(&res, "10.9.0.0/16");
        assert_eq!((best.cost, best.down), (510, false));
        assert_eq!(best.nexthops, [via4(3, "eth1")]);
        // Alone it is used, and says where it came from.
        let db = database(vec![root, with(2, 1, true), router(3, &[(nid(1, 0), 10)])]);
        let res = compute(&db, sid(1), IsLevel::L1, &hops);
        let best = find(&res, "10.9.0.0/16");
        assert_eq!((best.cost, best.down), (11, true));
    }

    #[test]
    fn two_pseudonodes_of_one_lan_are_one_next_hop() {
        // The DIS of the LAN changes: R1 and R2 list the old and the new pseudonode.
        let (old, new) = (nid(3, 1), nid(2, 1));
        let db = database(vec![
            router(1, &[(new, 10), (old, 10)]),
            router(2, &[(new, 10), (old, 10)]),
            pseudonode(3, 1, &[1, 2, 3]),
            pseudonode(2, 1, &[1, 2]),
        ]);
        let hops = [hop(2, Some(new), "eth0"), hop(2, Some(old), "eth0")];
        let res = compute(&db, sid(1), IsLevel::L2, &hops);
        assert_eq!(find(&res, "192.168.2.0/24").nexthops, [via4(2, "eth0")]);
    }

    #[test]
    fn a_neighbour_without_an_address_gives_no_route_for_that_family() {
        // R2 has no IPv4 address on the link. Neither its prefix nor the one of R3
        // behind it can be reached over IPv4; R3 also hangs off R4, at a higher
        // cost, which must not be used instead.
        let db = database(vec![
            router(1, &[(nid(2, 0), 10), (nid(4, 0), 10)]),
            router(2, &[(nid(1, 0), 10), (nid(3, 0), 10)]),
            router(3, &[(nid(2, 0), 10), (nid(4, 0), 50)]),
            router(4, &[(nid(1, 0), 10), (nid(3, 0), 50)]),
        ]);
        let mut two = hop(2, None, "eth0");
        two.v4 = None;
        let res = compute(&db, sid(1), IsLevel::L2, &[two, hop(4, None, "eth1")]);
        assert!(!has(&res, "192.168.2.0/24"));
        assert!(!has(&res, "192.168.3.0/24"));
        assert_eq!(
            find(&res, "2001:db8:3::/64").nexthops,
            vec![via6(2, "eth0")]
        );
        assert_eq!(find(&res, "192.168.4.0/24").nexthops, vec![via4(4, "eth1")]);
    }

    #[test]
    fn a_lan_member_without_an_adjacency_gives_no_route() {
        let lan = nid(2, 1);
        let db = database(vec![
            router(1, &[(lan, 10)]),
            router(2, &[(lan, 10)]),
            router(3, &[(lan, 10)]),
            pseudonode(2, 1, &[1, 2, 3]),
        ]);
        let res = compute(&db, sid(1), IsLevel::L2, &[hop(2, Some(lan), "eth0")]);
        assert!(has(&res, "192.168.2.0/24"));
        assert!(!has(&res, "192.168.3.0/24"));
    }

    fn find<'a>(res: &'a SpfResult, prefix: &str) -> &'a SpfRoute {
        let p: Prefix = prefix.parse().unwrap();
        res.routes
            .iter()
            .find(|r| r.prefix == p)
            .unwrap_or_else(|| panic!("no route for {prefix}"))
    }

    #[test]
    fn point_to_point_local_is_connected_and_far_via_gateway() {
        let mut db = Lsdb::new();
        // R1 <--10--> R2; each advertises a connected /24 and one interface address.
        db.install(lsp(
            sid(1),
            0,
            0,
            vec![
                Tlv::ExtendedIsReachability(vec![is_reach(nid(2, 0), 10)]),
                ip4([192, 168, 1, 0], 24, 1),
                iface4([10, 0, 12, 1]),
            ],
        ));
        db.install(lsp(
            sid(2),
            0,
            0,
            vec![
                Tlv::ExtendedIsReachability(vec![is_reach(nid(1, 0), 10)]),
                ip4([192, 168, 2, 0], 24, 1),
                iface4([10, 0, 12, 2]),
            ],
        ));

        let res = compute(&db, sid(1), IsLevel::L1, &[hop(2, None, "eth0")]);

        // The root's own prefix is connected (no gateway), at its own metric.
        let local = find(&res, "192.168.1.0/24");
        assert_eq!(local.cost, 1);
        assert!(local.nexthops.is_empty());

        // R2's prefix: 10 (link) + 1 (prefix metric), via the adjacency with R2.
        let far = find(&res, "192.168.2.0/24");
        assert_eq!(far.cost, 11);
        assert_eq!(far.nexthops, vec![via4(2, "eth0")]);

        assert_eq!(res.nodes.get(&nid(2, 0)), Some(&10));
        assert_eq!(res.nodes.get(&nid(1, 0)), Some(&0));
    }

    #[test]
    fn max_metric_link_is_excluded_from_the_spf() {
        let mut db = Lsdb::new();
        // R1 <--drained--> R2: both ends advertise the link at the maximum wide
        // metric (RFC 5305 §3 "do not use"). The adjacency still exists in the LSPs,
        // but the link must not carry transit.
        db.install(lsp(
            sid(1),
            0,
            0,
            vec![
                Tlv::ExtendedIsReachability(vec![is_reach(nid(2, 0), MAX_LINK_METRIC)]),
                ip4([192, 168, 1, 0], 24, 1),
                iface4([10, 0, 12, 1]),
            ],
        ));
        db.install(lsp(
            sid(2),
            0,
            0,
            vec![
                Tlv::ExtendedIsReachability(vec![is_reach(nid(1, 0), MAX_LINK_METRIC)]),
                ip4([192, 168, 2, 0], 24, 1),
                iface4([10, 0, 12, 2]),
            ],
        ));

        let res = compute(&db, sid(1), IsLevel::L1, &[hop(2, None, "eth0")]);

        // The root's own prefix is still connected.
        assert_eq!(find(&res, "192.168.1.0/24").cost, 1);
        // R2 is not reachable over the drained link: no node entry, no route.
        assert_eq!(res.nodes.get(&nid(2, 0)), None);
        assert!(!res
            .routes
            .iter()
            .any(|r| r.prefix.to_string() == "192.168.2.0/24"));
    }

    #[test]
    fn lan_pseudonode_relays_to_other_member() {
        let mut db = Lsdb::new();
        // R1 and R2 share a LAN whose DIS is R1, pseudonode 1.
        let pn = node_of(sid(1), 1);
        db.install(lsp(
            sid(1),
            0,
            0,
            vec![
                Tlv::ExtendedIsReachability(vec![is_reach(pn, 10)]),
                iface4([10, 0, 0, 1]),
            ],
        ));
        db.install(lsp(
            sid(2),
            0,
            0,
            vec![
                Tlv::ExtendedIsReachability(vec![is_reach(pn, 10)]),
                ip4([192, 168, 2, 0], 24, 5),
                iface4([10, 0, 0, 2]),
            ],
        ));
        // The pseudonode LSP: metric-0 edges back to both members.
        db.install(lsp(
            sid(1),
            1,
            0,
            vec![Tlv::ExtendedIsReachability(vec![
                is_reach(nid(1, 0), 0),
                is_reach(nid(2, 0), 0),
            ])],
        ));

        let res = compute(&db, sid(1), IsLevel::L1, &[hop(2, Some(pn), "eth0")]);

        // R2's prefix: 10 (root->pseudonode) + 0 (pseudonode->R2) + 5 (prefix).
        let far = find(&res, "192.168.2.0/24");
        assert_eq!(far.cost, 15);
        assert_eq!(far.nexthops, vec![via4(2, "eth0")]);
        assert_eq!(res.nodes.get(&nid(2, 0)), Some(&10));
        // The pseudonode is on the tree at the link cost.
        assert_eq!(res.nodes.get(&pn), Some(&10));
    }

    #[test]
    fn one_way_link_is_ignored() {
        let mut db = Lsdb::new();
        // R1 claims a link to R2, R2 never claims one back.
        db.install(lsp(
            sid(1),
            0,
            0,
            vec![Tlv::ExtendedIsReachability(vec![is_reach(nid(2, 0), 10)])],
        ));
        db.install(lsp(sid(2), 0, 0, vec![ip4([192, 168, 2, 0], 24, 1)]));

        let res = compute(&db, sid(1), IsLevel::L1, &[hop(2, None, "eth0")]);
        assert_eq!(res.nodes.get(&nid(2, 0)), None);
        assert!(res
            .routes
            .iter()
            .all(|r| r.prefix.to_string() != "192.168.2.0/24"));
    }

    #[test]
    fn purged_lsp_is_excluded() {
        let mut db = Lsdb::new();
        db.install(lsp(
            sid(1),
            0,
            0,
            vec![Tlv::ExtendedIsReachability(vec![is_reach(nid(2, 0), 10)])],
        ));
        let mut dead = lsp(
            sid(2),
            0,
            0,
            vec![
                Tlv::ExtendedIsReachability(vec![is_reach(nid(1, 0), 10)]),
                ip4([192, 168, 2, 0], 24, 1),
            ],
        );
        dead.remaining_lifetime = 0; // a purge
        db.install(dead);

        let res = compute(&db, sid(1), IsLevel::L1, &[hop(2, None, "eth0")]);
        assert_eq!(res.nodes.get(&nid(2, 0)), None);
    }

    #[test]
    fn a_router_without_fragment_zero_is_ignored() {
        let mut r2 = router(2, &[(nid(1, 0), 10)]);
        r2.lsp_id.fragment = 1;
        let mut db = database(vec![router(1, &[(nid(2, 0), 10)]), r2]);
        let hops = [hop(2, None, "eth0")];
        let reaches = |db: &Lsdb| {
            let res = compute(db, sid(1), IsLevel::L2, &hops);
            has(&res, "192.168.2.0/24")
        };
        assert!(!reaches(&db));
        // Only fragment one has the link back to us.
        db.install(router(2, &[]));
        assert!(reaches(&db));
    }

    #[test]
    fn overloaded_node_is_not_transited_but_its_prefix_is_reached() {
        let mut db = Lsdb::new();
        // R1 -- R2(overloaded) -- R3. R2's own prefix is still reachable; R3 is not
        // reachable *through* R2.
        db.install(lsp(
            sid(1),
            0,
            0,
            vec![
                Tlv::ExtendedIsReachability(vec![is_reach(nid(2, 0), 10)]),
                iface4([10, 0, 12, 1]),
            ],
        ));
        let mut r2 = lsp(
            sid(2),
            0,
            0,
            vec![
                Tlv::ExtendedIsReachability(vec![is_reach(nid(1, 0), 10), is_reach(nid(3, 0), 10)]),
                ip4([192, 168, 2, 0], 24, 1),
                iface4([10, 0, 12, 2]),
            ],
        );
        r2.overload = true;
        db.install(r2);
        db.install(lsp(
            sid(3),
            0,
            0,
            vec![
                Tlv::ExtendedIsReachability(vec![is_reach(nid(2, 0), 10)]),
                ip4([192, 168, 3, 0], 24, 1),
            ],
        ));

        let res = compute(&db, sid(1), IsLevel::L1, &[hop(2, None, "eth0")]);
        // R2 itself and its prefix are reached.
        assert_eq!(res.nodes.get(&nid(2, 0)), Some(&10));
        assert_eq!(find(&res, "192.168.2.0/24").cost, 11);
        // R3, only reachable through the overloaded R2, is not.
        assert_eq!(res.nodes.get(&nid(3, 0)), None);
        assert!(res
            .routes
            .iter()
            .all(|r| r.prefix.to_string() != "192.168.3.0/24"));
    }

    #[test]
    fn attached_bit_yields_a_default_route_in_l1_only() {
        let mut db = Lsdb::new();
        db.install(lsp(
            sid(1),
            0,
            0,
            vec![
                Tlv::ExtendedIsReachability(vec![is_reach(nid(2, 0), 10)]),
                iface4([10, 0, 12, 1]),
            ],
        ));
        // R2 is an L1L2 router attached to the backbone, supporting IPv4.
        let mut r2 = lsp(
            sid(2),
            0,
            0,
            vec![
                Tlv::ExtendedIsReachability(vec![is_reach(nid(1, 0), 10)]),
                Tlv::ProtocolsSupported(vec![NLPID_IPV4]),
                iface4([10, 0, 12, 2]),
            ],
        );
        r2.attached = 0b0001;
        db.install(r2);

        // In L1, the attached bit draws a default route towards R2, apart from the
        // advertised routes. No IPv6 default: R2 did not advertise IPv6 support.
        let hops = [hop(2, None, "eth0")];
        let l1 = compute(&db, sid(1), IsLevel::L1, &hops);
        assert_eq!(
            l1.attached_defaults,
            vec![SpfRoute {
                prefix: default_v4(),
                cost: 10,
                down: true,
                own: false,
                nexthops: vec![via4(2, "eth0")],
            }]
        );
        assert!(!has(&l1, "0.0.0.0/0"));

        // In L2, the attached bit is meaningless: no default route.
        let l2 = compute(&db, sid(1), IsLevel::L2, &hops);
        assert!(l2.attached_defaults.is_empty() && !has(&l2, "0.0.0.0/0"));
    }

    #[test]
    fn dual_stack_ipv6_reachability() {
        let mut db = Lsdb::new();
        db.install(lsp(
            sid(1),
            0,
            0,
            vec![
                Tlv::ExtendedIsReachability(vec![is_reach(nid(2, 0), 10)]),
                Tlv::Ipv6InterfaceAddresses(vec![Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)]),
            ],
        ));
        db.install(lsp(
            sid(2),
            0,
            0,
            vec![
                Tlv::ExtendedIsReachability(vec![is_reach(nid(1, 0), 10)]),
                Tlv::Ipv6Reachability(vec![Ipv6Reach {
                    metric: 5,
                    up_down: false,
                    external: false,
                    prefix_len: 64,
                    prefix: Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 0),
                    sub_tlvs: None,
                }]),
                Tlv::Ipv6InterfaceAddresses(vec![Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2)]),
            ],
        ));

        let res = compute(&db, sid(1), IsLevel::L2, &[hop(2, None, "eth0")]);
        let far = find(&res, "2001:db8:2::/64");
        assert_eq!(far.cost, 15);
        assert_eq!(far.nexthops, vec![via6(2, "eth0")]);
    }

    #[test]
    fn equal_cost_paths_merge_into_ecmp() {
        let mut db = Lsdb::new();
        // R1 reaches R3 two ways at equal cost: via R2 and via R4.
        db.install(lsp(
            sid(1),
            0,
            0,
            vec![
                Tlv::ExtendedIsReachability(vec![is_reach(nid(2, 0), 10), is_reach(nid(4, 0), 10)]),
                iface4([10, 0, 1, 1]),
            ],
        ));
        db.install(lsp(
            sid(2),
            0,
            0,
            vec![
                Tlv::ExtendedIsReachability(vec![is_reach(nid(1, 0), 10), is_reach(nid(3, 0), 5)]),
                iface4([10, 0, 12, 2]),
            ],
        ));
        db.install(lsp(
            sid(4),
            0,
            0,
            vec![
                Tlv::ExtendedIsReachability(vec![is_reach(nid(1, 0), 10), is_reach(nid(3, 0), 5)]),
                iface4([10, 0, 14, 4]),
            ],
        ));
        db.install(lsp(
            sid(3),
            0,
            0,
            vec![
                Tlv::ExtendedIsReachability(vec![is_reach(nid(2, 0), 5), is_reach(nid(4, 0), 5)]),
                ip4([192, 168, 3, 0], 24, 1),
            ],
        ));

        let res = compute(
            &db,
            sid(1),
            IsLevel::L1,
            &[hop(2, None, "eth0"), hop(4, None, "eth1")],
        );
        assert_eq!(res.nodes.get(&nid(3, 0)), Some(&15));
        let far = find(&res, "192.168.3.0/24");
        assert_eq!(far.cost, 16);
        assert_eq!(far.nexthops, vec![via4(2, "eth0"), via4(4, "eth1")]);
    }

    #[test]
    fn to_route_maps_protocol_metric_and_nexthops() {
        let mut db = Lsdb::new();
        db.install(lsp(
            sid(1),
            0,
            0,
            vec![
                Tlv::ExtendedIsReachability(vec![is_reach(nid(2, 0), 10)]),
                ip4([192, 168, 1, 0], 24, 1),
                iface4([10, 0, 12, 1]),
            ],
        ));
        db.install(lsp(
            sid(2),
            0,
            0,
            vec![
                Tlv::ExtendedIsReachability(vec![is_reach(nid(1, 0), 10)]),
                ip4([192, 168, 2, 0], 24, 1),
                iface4([10, 0, 12, 2]),
            ],
        ));

        let res = compute(&db, sid(1), IsLevel::L1, &[hop(2, None, "eth0")]);
        let far = find(&res, "192.168.2.0/24").to_route().unwrap();
        assert_eq!(far.protocol, Protocol::Isis);
        assert_eq!(far.metric, 11);
        assert_eq!(far.preference, Protocol::Isis.default_preference());
        assert_eq!(far.nexthops, vec![via4(2, "eth0")]);

        // Our own prefix is no route to install.
        assert_eq!(find(&res, "192.168.1.0/24").to_route(), None);
    }
}

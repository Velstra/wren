//! The BGP coordinator's side of BMP (RFC 7854): what it hands the BMP client, and
//! the state it keeps so a monitoring station can always be brought back in sync.
//!
//! Live observations are offered with `try_send`, so a slow or absent station never
//! back-pressures routing. Alongside, the coordinator keeps a [`BmpFeed`] mirror of
//! exactly what the Route Monitoring stream has conveyed: every Established peer
//! (with its Peer Up) and that peer's pre-policy Adj-RIB-In, as the latest received
//! UPDATE announcing each NLRI. Whenever the stream can no longer be trusted, the
//! feed answers with a snapshot built from that mirror (§5: Peer Up for every peer,
//! then a Route Monitoring dump of its Adj-RIB-In):
//!
//! - the client (re)connected to a station and asked for one, by bumping the
//!   request epoch it shares with the coordinator ([`BmpLink`]); or
//! - an offer found the queue full: the event is lost, so the feed stops offering
//!   live events (they would only extend the gap) and marks itself dirty.
//!
//! A pending snapshot is sent as soon as the queue has room (never awaited by the
//! coordinator itself; see [`BmpLink::wake`]). Ordering is defined by the
//! coordinator's single thread: a snapshot reflects every observation it processed
//! before building it, and every later observation follows it in the queue. The
//! client discards queued events until a snapshot at least as new as its request,
//! and treats a snapshot arriving mid-stream as a gap — it terminates the
//! connection and starts over, so the station never keeps stale routes.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::Arc;

use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::mpsc::OwnedPermit;
use tokio::sync::{mpsc, watch};
use tracing::{info, warn};
use wren_bgp::attr::PathAttribute;
use wren_bgp::evpn::EvpnKey;
use wren_bgp::flowspec_rib::FlowSpecNlri;
use wren_bgp::link_state::LinkStateNlri;
use wren_bgp::message::{AddPath, Message, Update};
use wren_bgp::sr_policy::SrPolicyNlri;
use wren_bgp::vpn::VpnKey;
use wren_core::Prefix;

use crate::bmp::{BmpEvent, PeerUp};

/// Open the BMP channel: the coordinator's [`BmpFeed`] and [`BmpLink`], and the
/// client's [`BmpSource`].
pub fn channel(capacity: usize) -> (BmpFeed, BmpLink, BmpSource) {
    let (tx, rx) = mpsc::channel(capacity);
    let (requests_tx, requests_rx) = watch::channel(0);
    let feed = BmpFeed {
        tx: tx.clone(),
        peers: BTreeMap::new(),
        dirty: false,
    };
    let link = BmpLink {
        tx,
        requests: requests_rx,
    };
    let source = BmpSource {
        rx,
        requests: requests_tx,
    };
    (feed, link, source)
}

/// The BMP client's end: the event queue, and the request epoch it bumps to ask the
/// coordinator for a fresh snapshot.
pub struct BmpSource {
    pub(crate) rx: mpsc::Receiver<BmpEvent>,
    pub(crate) requests: watch::Sender<u64>,
}

/// What [`BmpLink::wake`] woke the coordinator for.
pub enum Wake {
    /// The client asked for a snapshot: mark the feed dirty.
    Requested,
    /// The feed is dirty and the queue has room: send the snapshot, tagged with the
    /// latest request epoch.
    Room {
        /// The queue slot for the snapshot.
        permit: OwnedPermit<BmpEvent>,
        /// The newest request the snapshot answers.
        epoch: u64,
    },
}

/// The coordinator's wake-up source for BMP resynchronisation, kept apart from the
/// [`BmpFeed`] so it can be awaited in a `select!` arm whose handler uses the feed.
pub struct BmpLink {
    tx: mpsc::Sender<BmpEvent>,
    requests: watch::Receiver<u64>,
}

impl BmpLink {
    /// Wait for a reason to act: a new snapshot request, or — when the feed is
    /// `dirty` — room in the queue for the snapshot. Never resolves once the client
    /// is gone.
    pub async fn wake(&mut self, dirty: bool) -> Wake {
        let room = async {
            if dirty {
                self.tx.clone().reserve_owned().await.ok()
            } else {
                None
            }
        };
        tokio::select! {
            Ok(()) = self.requests.changed() => Wake::Requested,
            Some(permit) = room => Wake::Room {
                permit,
                // Consume the request too: when it and the room were ready together,
                // this snapshot answers it, and a second one would look like a gap.
                epoch: *self.requests.borrow_and_update(),
            },
            else => std::future::pending().await,
        }
    }
}

/// [`BmpLink::wake`] for an optional link: never resolves without one.
pub async fn wake(link: &mut Option<BmpLink>, dirty: bool) -> Wake {
    match link {
        Some(link) => link.wake(dirty).await,
        None => std::future::pending().await,
    }
}

/// One NLRI of a peer's Adj-RIB-In, in any family the coordinator decodes. ADD-PATH
/// Path Identifiers are not part of the key: the monitored stream does not carry
/// them either (see `RouteMonitor`), so a station keys routes the same way.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum NlriKey {
    /// IPv4 unicast in the base UPDATE NLRI / Withdrawn Routes fields.
    Base(Prefix),
    /// An IP prefix of another family, in MP_REACH/MP_UNREACH_NLRI.
    Mp {
        afi: u16,
        safi: u8,
        prefix: Prefix,
    },
    Evpn(EvpnKey),
    FlowSpec(FlowSpecNlri),
    SrPolicy {
        afi: u16,
        nlri: SrPolicyNlri,
    },
    LinkState(LinkStateNlri),
    /// A VPN-IPv4 route, keyed by `(RD, prefix)` — a withdrawal carries no label.
    Vpn(VpnKey),
}

/// The NLRI an UPDATE withdraws, and those it announces.
fn nlri_of(update: &Update) -> (Vec<NlriKey>, Vec<NlriKey>) {
    let mut withdrawn: Vec<NlriKey> = update.withdrawn.iter().map(|p| NlriKey::Base(*p)).collect();
    let mut announced: Vec<NlriKey> = update.nlri.iter().map(|p| NlriKey::Base(*p)).collect();
    for attr in &update.attributes {
        match attr {
            PathAttribute::MpReachNlri {
                afi, safi, nlri, ..
            } => announced.extend(nlri.iter().map(|p| NlriKey::Mp {
                afi: *afi,
                safi: *safi,
                prefix: *p,
            })),
            PathAttribute::MpUnreachNlri {
                afi,
                safi,
                withdrawn: w,
                ..
            } => withdrawn.extend(w.iter().map(|p| NlriKey::Mp {
                afi: *afi,
                safi: *safi,
                prefix: *p,
            })),
            PathAttribute::MpReachEvpn { nlri, .. } => {
                announced.extend(nlri.iter().map(|n| NlriKey::Evpn(n.key())))
            }
            PathAttribute::MpUnreachEvpn { withdrawn: w } => {
                withdrawn.extend(w.iter().map(|n| NlriKey::Evpn(n.key())))
            }
            PathAttribute::MpReachFlowSpec { afi, nlri, .. } => {
                announced.extend(nlri.iter().map(|spec| flowspec_key(*afi, spec)))
            }
            PathAttribute::MpUnreachFlowSpec { afi, withdrawn: w } => {
                withdrawn.extend(w.iter().map(|spec| flowspec_key(*afi, spec)))
            }
            PathAttribute::MpReachSrPolicy { afi, nlri, .. } => {
                announced.extend(nlri.iter().map(|n| NlriKey::SrPolicy {
                    afi: *afi,
                    nlri: *n,
                }))
            }
            PathAttribute::MpUnreachSrPolicy { afi, withdrawn: w } => {
                withdrawn.extend(w.iter().map(|n| NlriKey::SrPolicy {
                    afi: *afi,
                    nlri: *n,
                }))
            }
            PathAttribute::MpReachLinkState { nlri, .. } => {
                announced.extend(nlri.iter().cloned().map(NlriKey::LinkState))
            }
            PathAttribute::MpUnreachLinkState { withdrawn: w } => {
                withdrawn.extend(w.iter().cloned().map(NlriKey::LinkState))
            }
            PathAttribute::MpReachVpn { nlri, .. } => {
                announced.extend(nlri.iter().map(|n| NlriKey::Vpn(n.key())))
            }
            PathAttribute::MpUnreachVpn { withdrawn: w } => {
                withdrawn.extend(w.iter().map(|n| NlriKey::Vpn(n.key())))
            }
            _ => {}
        }
    }
    (withdrawn, announced)
}

fn flowspec_key(afi: u16, spec: &wren_bgp::flowspec::FlowSpec) -> NlriKey {
    NlriKey::FlowSpec(FlowSpecNlri {
        afi,
        spec: spec.clone(),
    })
}

/// `update` cut down to the NLRI in `keep` (each taken at most once, and removed
/// from `keep`): no withdrawals, no ADD-PATH ids, and every other attribute as
/// received. `None` when nothing is left to announce.
fn restrict(update: &Update, keep: &mut BTreeSet<NlriKey>) -> Option<Update> {
    let mut take = |key: NlriKey| keep.remove(&key);
    let nlri: Vec<Prefix> = update
        .nlri
        .iter()
        .copied()
        .filter(|p| take(NlriKey::Base(*p)))
        .collect();
    let mut announces = !nlri.is_empty();
    let mut attributes = Vec::with_capacity(update.attributes.len());
    for attr in &update.attributes {
        let kept = match attr.clone() {
            PathAttribute::MpUnreachNlri { .. }
            | PathAttribute::MpUnreachEvpn { .. }
            | PathAttribute::MpUnreachFlowSpec { .. }
            | PathAttribute::MpUnreachSrPolicy { .. }
            | PathAttribute::MpUnreachLinkState { .. }
            | PathAttribute::MpUnreachVpn { .. } => continue,
            PathAttribute::MpReachNlri {
                afi,
                safi,
                next_hop,
                mut nlri,
                ..
            } => {
                nlri.retain(|p| {
                    take(NlriKey::Mp {
                        afi,
                        safi,
                        prefix: *p,
                    })
                });
                (!nlri.is_empty()).then_some(PathAttribute::MpReachNlri {
                    afi,
                    safi,
                    next_hop,
                    nlri,
                    path_ids: vec![],
                })
            }
            PathAttribute::MpReachEvpn { next_hop, mut nlri } => {
                nlri.retain(|n| take(NlriKey::Evpn(n.key())));
                (!nlri.is_empty()).then_some(PathAttribute::MpReachEvpn { next_hop, nlri })
            }
            PathAttribute::MpReachFlowSpec {
                afi,
                next_hop,
                mut nlri,
            } => {
                nlri.retain(|spec| take(flowspec_key(afi, spec)));
                (!nlri.is_empty()).then_some(PathAttribute::MpReachFlowSpec {
                    afi,
                    next_hop,
                    nlri,
                })
            }
            PathAttribute::MpReachSrPolicy {
                afi,
                next_hop,
                mut nlri,
            } => {
                nlri.retain(|n| take(NlriKey::SrPolicy { afi, nlri: *n }));
                (!nlri.is_empty()).then_some(PathAttribute::MpReachSrPolicy {
                    afi,
                    next_hop,
                    nlri,
                })
            }
            PathAttribute::MpReachLinkState { next_hop, mut nlri } => {
                nlri.retain(|n| take(NlriKey::LinkState(n.clone())));
                (!nlri.is_empty()).then_some(PathAttribute::MpReachLinkState { next_hop, nlri })
            }
            PathAttribute::MpReachVpn { next_hop, mut nlri } => {
                nlri.retain(|n| take(NlriKey::Vpn(n.key())));
                (!nlri.is_empty()).then_some(PathAttribute::MpReachVpn { next_hop, nlri })
            }
            other => {
                attributes.push(other);
                continue;
            }
        };
        if let Some(attr) = kept {
            announces = true;
            attributes.push(attr);
        }
    }
    announces.then_some(Update {
        attributes,
        nlri,
        ..Default::default()
    })
}

/// Encode an UPDATE as the full BGP PDU a Route Monitoring message carries
/// (4-octet AS_PATH; ADD-PATH Path Identifiers are not reproduced).
pub fn monitored_pdu(update: &Update) -> Vec<u8> {
    Message::Update(update.clone()).encode(true, AddPath::ipv4(false))
}

/// A peer the station has been told is up, and what it has been told it sent.
struct MonitoredPeer {
    up: PeerUp,
    /// The pre-policy Adj-RIB-In: for each NLRI, the latest UPDATE announcing it.
    adj_rib_in: BTreeMap<NlriKey, Arc<Update>>,
}

impl MonitoredPeer {
    fn apply(&mut self, update: Update) {
        let (withdrawn, announced) = nlri_of(&update);
        for key in &withdrawn {
            self.adj_rib_in.remove(key);
        }
        if announced.is_empty() {
            return;
        }
        let update = Arc::new(update);
        for key in announced {
            self.adj_rib_in.insert(key, update.clone());
        }
    }

    /// The Route Monitoring dump of this peer's Adj-RIB-In: each retained UPDATE
    /// once, cut down to the NLRI it still holds, in NLRI order of first use.
    fn dump(&self) -> Vec<Update> {
        let mut order: Vec<&Arc<Update>> = Vec::new();
        let mut groups: HashMap<*const Update, BTreeSet<NlriKey>> = HashMap::new();
        for (key, update) in &self.adj_rib_in {
            let group = groups.entry(Arc::as_ptr(update)).or_insert_with(|| {
                order.push(update);
                BTreeSet::new()
            });
            group.insert(key.clone());
        }
        order
            .into_iter()
            .filter_map(|update| {
                let keep = groups.get_mut(&Arc::as_ptr(update))?;
                restrict(update, keep)
            })
            .collect()
    }
}

/// The coordinator's BMP state: the queue to the client and the mirror of what the
/// station has been told, from which a snapshot can always be rebuilt.
pub struct BmpFeed {
    tx: mpsc::Sender<BmpEvent>,
    peers: BTreeMap<IpAddr, MonitoredPeer>,
    /// An event was lost (or a snapshot was requested) and no snapshot has been
    /// queued since: live events are not offered until one is.
    dirty: bool,
}

impl BmpFeed {
    /// Whether a snapshot is owed to the client.
    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    /// A session reached Established: a Peer Up, with an empty Adj-RIB-In.
    pub fn peer_up(&mut self, up: PeerUp) {
        // A new session replacing one the station still holds (a collision the new
        // connection won): retire the old one first, so the station drops its routes
        // just as the mirror does.
        self.peer_down(up.peer);
        let event = BmpEvent::PeerUp(up.clone());
        self.peers.insert(
            up.peer,
            MonitoredPeer {
                up,
                adj_rib_in: BTreeMap::new(),
            },
        );
        self.offer(event);
    }

    /// A session left Established, or its neighbour was removed: a Peer Down, if
    /// the station was told the peer was up.
    pub fn peer_down(&mut self, peer: IpAddr) {
        if let Some(gone) = self.peers.remove(&peer) {
            self.offer(BmpEvent::PeerDown {
                peer,
                asn: gone.up.asn,
                bgp_id: gone.up.bgp_id,
            });
        }
    }

    /// A peer sent `update`: a Route Monitoring message, and the peer's mirrored
    /// Adj-RIB-In follows it. Ignored for a peer that is not up.
    pub fn route_monitor(&mut self, peer: IpAddr, update: &Update) {
        let Some(monitored) = self.peers.get_mut(&peer) else {
            return;
        };
        monitored.apply(update.clone());
        if self.dirty {
            return; // the coming snapshot carries it; skip encoding
        }
        let event = BmpEvent::RouteMonitor {
            peer,
            asn: monitored.up.asn,
            bgp_id: monitored.up.bgp_id,
            update: monitored_pdu(update),
        };
        self.offer(event);
    }

    /// Act on a [`BmpLink::wake`].
    pub fn on_wake(&mut self, wake: Wake) {
        match wake {
            Wake::Requested => self.dirty = true,
            Wake::Room { permit, epoch } => {
                let events = self.snapshot();
                info!(
                    epoch,
                    peers = self.peers.len(),
                    messages = events.len(),
                    "BMP resynchronising the monitoring station"
                );
                permit.send(BmpEvent::Snapshot { epoch, events });
                self.dirty = false;
            }
        }
    }

    /// Peer Up for every monitored peer, each followed by its Adj-RIB-In.
    fn snapshot(&self) -> Vec<BmpEvent> {
        let mut events = Vec::new();
        for (peer, monitored) in &self.peers {
            events.push(BmpEvent::PeerUp(monitored.up.clone()));
            events.extend(
                monitored
                    .dump()
                    .iter()
                    .map(|update| BmpEvent::RouteMonitor {
                        peer: *peer,
                        asn: monitored.up.asn,
                        bgp_id: monitored.up.bgp_id,
                        update: monitored_pdu(update),
                    }),
            );
        }
        events
    }

    fn offer(&mut self, event: BmpEvent) {
        if self.dirty {
            return; // the coming snapshot will carry this observation
        }
        match self.tx.try_send(event) {
            Ok(()) | Err(TrySendError::Closed(_)) => {}
            Err(TrySendError::Full(_)) => {
                warn!("BMP event queue full; resynchronising the monitoring station");
                self.dirty = true;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wren_bgp::attr::Origin;
    use wren_bgp::{AFI_IPV6, SAFI_UNICAST};

    fn peer() -> MonitoredPeer {
        MonitoredPeer {
            up: PeerUp {
                peer: "192.0.2.1".parse().unwrap(),
                asn: 65001,
                bgp_id: "192.0.2.1".parse().unwrap(),
                local_addr: "192.0.2.254".parse().unwrap(),
                local_port: 179,
                remote_port: 40000,
                sent_open: Vec::new(),
                received_open: Vec::new(),
            },
            adj_rib_in: BTreeMap::new(),
        }
    }

    fn prefixes(list: &[&str]) -> Vec<Prefix> {
        list.iter().map(|p| p.parse().unwrap()).collect()
    }

    fn announce(v4: &[&str], v6: &[&str], med: u32) -> Update {
        Update {
            attributes: vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(Vec::new()),
                PathAttribute::NextHop("192.0.2.1".parse().unwrap()),
                PathAttribute::MultiExitDisc(med),
                PathAttribute::MpReachNlri {
                    afi: AFI_IPV6,
                    safi: SAFI_UNICAST,
                    next_hop: vec![0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                    nlri: prefixes(v6),
                    path_ids: vec![],
                },
            ],
            nlri: prefixes(v4),
            nlri_path_ids: vec![7; v4.len()],
            ..Update::default()
        }
    }

    /// The dump as `(med, base NLRI, MP_REACH NLRI)` per UPDATE.
    fn summary(dump: &[Update]) -> Vec<(u32, Vec<String>, Vec<String>)> {
        let strings = |list: &[Prefix]| list.iter().map(ToString::to_string).collect();
        dump.iter()
            .map(|u| {
                let mut med = 0;
                let mut mp = Vec::new();
                for attr in &u.attributes {
                    match attr {
                        PathAttribute::MultiExitDisc(m) => med = *m,
                        PathAttribute::MpReachNlri { nlri, .. } => mp = strings(nlri),
                        PathAttribute::MpUnreachNlri { .. } => panic!("a dump withdraws nothing"),
                        _ => {}
                    }
                }
                assert!(u.withdrawn.is_empty() && u.nlri_path_ids.is_empty());
                (med, strings(&u.nlri), mp)
            })
            .collect()
    }

    /// Drive `link` like the coordinator does until it has nothing more to do.
    async fn settle(feed: &mut BmpFeed, link: &mut BmpLink) {
        use std::time::Duration;
        while let Ok(wake) =
            tokio::time::timeout(Duration::from_millis(20), link.wake(feed.is_dirty())).await
        {
            feed.on_wake(wake);
        }
    }

    #[tokio::test]
    async fn a_request_racing_room_for_a_pending_snapshot_gets_one_snapshot() {
        // `select!` picks among ready branches at random, so repeat the race.
        for _ in 0..32 {
            let (mut feed, mut link, mut source) = channel(1);
            feed.peer_up(peer().up);
            // Overflow while the client is away: the feed owes a snapshot…
            feed.route_monitor(peer().up.peer, &Update::default());
            assert!(feed.is_dirty());
            // …and the reconnecting client asks for one and makes room.
            source.requests.send_modify(|epoch| *epoch += 1);
            assert!(matches!(source.rx.recv().await, Some(BmpEvent::PeerUp(_))));
            settle(&mut feed, &mut link).await;
            let mut snapshots = 0;
            while let Ok(event) = source.rx.try_recv() {
                assert!(matches!(event, BmpEvent::Snapshot { epoch: 1, .. }));
                snapshots += 1;
            }
            assert_eq!(snapshots, 1);
            assert!(!feed.is_dirty());
        }
    }

    #[tokio::test]
    async fn a_session_replacing_a_monitored_one_is_announced_down_then_up() {
        let (mut feed, _link, mut source) = channel(8);
        let up = peer().up;
        feed.peer_up(up.clone());
        feed.route_monitor(up.peer, &announce(&["10.1.0.0/24"], &[], 1));
        feed.peer_up(up.clone());
        let kinds: Vec<&str> = std::iter::from_fn(|| source.rx.try_recv().ok())
            .map(|event| match event {
                BmpEvent::PeerUp(_) => "up",
                BmpEvent::PeerDown { .. } => "down",
                BmpEvent::RouteMonitor { .. } => "route",
                BmpEvent::Snapshot { .. } => "snapshot",
            })
            .collect();
        assert_eq!(kinds, ["up", "route", "down", "up"]);
        assert!(feed.peers[&up.peer].adj_rib_in.is_empty());
    }

    #[test]
    fn the_dump_holds_each_live_nlri_once_with_its_latest_attributes() {
        let mut monitored = peer();
        monitored.apply(announce(
            &["10.1.0.0/24", "10.2.0.0/24", "10.3.0.0/24"],
            &["2001:db8:1::/48", "2001:db8:2::/48"],
            1,
        ));
        // A newer path for one prefix of each family…
        monitored.apply(announce(&["10.2.0.0/24"], &["2001:db8:2::/48"], 2));
        // …and withdrawals in both families.
        monitored.apply(Update {
            withdrawn: prefixes(&["10.3.0.0/24"]),
            attributes: vec![PathAttribute::MpUnreachNlri {
                afi: AFI_IPV6,
                safi: SAFI_UNICAST,
                withdrawn: prefixes(&["2001:db8:1::/48"]),
                path_ids: vec![],
            }],
            ..Update::default()
        });
        assert_eq!(
            summary(&monitored.dump()),
            [
                (1, vec!["10.1.0.0/24".to_string()], vec![]),
                (
                    2,
                    vec!["10.2.0.0/24".to_string()],
                    vec!["2001:db8:2::/48".to_string()]
                ),
            ]
        );
        // Everything withdrawn: nothing left to dump.
        monitored.apply(Update {
            withdrawn: prefixes(&["10.1.0.0/24", "10.2.0.0/24"]),
            attributes: vec![PathAttribute::MpUnreachNlri {
                afi: AFI_IPV6,
                safi: SAFI_UNICAST,
                withdrawn: prefixes(&["2001:db8:2::/48"]),
                path_ids: vec![],
            }],
            ..Update::default()
        });
        assert!(monitored.dump().is_empty());
    }

    #[test]
    fn vpn_routes_are_mirrored_by_rd_and_prefix() {
        use wren_bgp::vpn::VpnNlri;
        let vpn = |rd: &str, prefix: &str, label| VpnNlri {
            rd: wren_core::RouteDistinguisher::parse(rd).unwrap().into(),
            prefix: prefix.parse().unwrap(),
            label,
        };
        let mut monitored = peer();
        monitored.apply(Update {
            attributes: vec![PathAttribute::MpReachVpn {
                next_hop: vec![0; 12],
                nlri: vec![
                    vpn("65001:1", "10.1.0.0/24", 16),
                    vpn("65001:2", "10.1.0.0/24", 17),
                ],
            }],
            ..Update::default()
        });
        // The withdrawal carries the compatibility label, not the advertised one,
        // and still takes out exactly the (RD, prefix) it names.
        monitored.apply(Update {
            attributes: vec![PathAttribute::MpUnreachVpn {
                withdrawn: vec![vpn("65001:1", "10.1.0.0/24", 0x80000)],
            }],
            ..Update::default()
        });
        let dump = monitored.dump();
        assert_eq!(dump.len(), 1);
        assert!(matches!(
            &dump[0].attributes[..],
            [PathAttribute::MpReachVpn { nlri, .. }] if nlri == &vec![vpn("65001:2", "10.1.0.0/24", 17)]
        ));
    }
}

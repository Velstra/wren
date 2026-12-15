//! The BGP Monitoring Protocol (BMP, RFC 7854) client: stream this speaker's BGP
//! state to a monitoring station.
//!
//! One async task. It connects out to the configured station, sends an Initiation
//! message, then forwards the observations the central BGP task hands it over a
//! channel — a Peer Up when a session establishes, a Route Monitoring message
//! wrapping each UPDATE a peer sends, and a Peer Down when a session drops. On a
//! write failure, or when the station closes the connection, it reconnects
//! (re-sending Initiation) with a fixed backoff. The wire codec lives in
//! [`wren_bgp::bmp`]; this module is only the session and I/O.
//!
//! The central task never waits for the station: it offers events with `try_send`.
//! What keeps the station correct anyway is the snapshot handshake described in
//! [`crate::bmp_feed`]: every connection starts from a snapshot of the current state
//! (a Peer Up for every Established peer and a Route Monitoring dump of its
//! Adj-RIB-In, RFC 7854 §5), and a lost event makes the central task send a fresh
//! snapshot, on which the client terminates the connection and starts over.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{sleep, timeout};
use tracing::{info, warn};

use wren_bgp::bmp::{self, PerPeerHeader};

use crate::bmp_feed::BmpSource;

/// How long to wait for the TCP connection to the station before retrying.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// A connected, non-reading station must not wedge the exporter indefinitely.
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long to wait after a session fails before reconnecting.
const RECONNECT_BACKOFF: Duration = if cfg!(test) {
    Duration::from_millis(50)
} else {
    Duration::from_secs(10)
};
/// How long to wait before reconnecting after dropping a session that missed events
/// — short, as the station is fine, but enough that a station too slow to keep up
/// does not turn into back-to-back full dumps.
const RESYNC_BACKOFF: Duration = if cfg!(test) {
    Duration::from_millis(10)
} else {
    Duration::from_secs(1)
};
/// Termination reason (RFC 7854 §4.5.1): the session is closed administratively.
const TERMINATION_ADMIN_CLOSE: u16 = 0;
/// Termination reason (RFC 7854 §4.5.1): resources for the session were exhausted —
/// here, events were lost, so the station is resynchronised on a new connection.
const TERMINATION_OUT_OF_RESOURCES: u16 = 2;

/// The configured BMP monitoring station.
pub struct BmpConfig {
    /// The station's address (host:port; the BMP port is conventionally 11019/tcp).
    pub station: SocketAddr,
    /// The sysName reported in the Initiation message.
    pub sys_name: String,
    /// The sysDescr reported in the Initiation message.
    pub sys_descr: String,
}

/// A session that reached Established, as a Peer Up Notification (RFC 7854 §4.10)
/// describes it.
#[derive(Clone)]
pub struct PeerUp {
    /// The peer's transport address.
    pub peer: IpAddr,
    /// The peer's AS.
    pub asn: u32,
    /// The peer's BGP Identifier.
    pub bgp_id: Ipv4Addr,
    /// Our local address on the session.
    pub local_addr: IpAddr,
    /// Our local TCP port.
    pub local_port: u16,
    /// The peer's TCP port.
    pub remote_port: u16,
    /// The OPEN we sent, a full BGP PDU.
    pub sent_open: Vec<u8>,
    /// The OPEN we received, a full BGP PDU.
    pub received_open: Vec<u8>,
}

/// An observation the central BGP task hands the BMP client to forward. Each carries
/// the peer identity needed to build the Per-Peer Header, plus the message-specific
/// payload (the OPENs for Peer Up, the encoded UPDATE PDU for Route Monitoring).
pub enum BmpEvent {
    /// A session reached Established → a Peer Up Notification (RFC 7854 §4.10).
    PeerUp(PeerUp),
    /// A session left Established → a Peer Down Notification (§4.9).
    PeerDown {
        /// The peer's transport address.
        peer: IpAddr,
        /// The peer's AS.
        asn: u32,
        /// The peer's BGP Identifier.
        bgp_id: Ipv4Addr,
    },
    /// A peer sent an UPDATE → a Route Monitoring message (§4.6).
    RouteMonitor {
        /// The peer's transport address.
        peer: IpAddr,
        /// The peer's AS.
        asn: u32,
        /// The peer's BGP Identifier.
        bgp_id: Ipv4Addr,
        /// The UPDATE re-encoded as a full BGP PDU.
        update: Vec<u8>,
    },
    /// The complete state to (re)start a station from: a Peer Up for every
    /// Established peer, each followed by Route Monitoring for its Adj-RIB-In.
    Snapshot {
        /// The newest snapshot request this one answers (see [`crate::bmp_feed`]).
        epoch: u64,
        /// The Peer Up and Route Monitoring events, in sending order.
        events: Vec<BmpEvent>,
    },
}

/// The current time as (seconds, microseconds) since the Unix epoch, for the
/// Per-Peer Header timestamp. A clock before the epoch reports zero.
fn now() -> (u32, u32) {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => (d.as_secs() as u32, d.subsec_micros()),
        Err(_) => (0, 0),
    }
}

/// Encode one event into its BMP message(s), stamping it with the current time.
fn encode_event(ev: &BmpEvent) -> Vec<u8> {
    let (secs, micros) = now();
    match ev {
        BmpEvent::PeerUp(up) => {
            let pph = PerPeerHeader::global(up.peer, up.asn, up.bgp_id, secs, micros);
            bmp::peer_up(
                &pph,
                up.local_addr,
                up.local_port,
                up.remote_port,
                &up.sent_open,
                &up.received_open,
            )
        }
        BmpEvent::PeerDown { peer, asn, bgp_id } => {
            let pph = PerPeerHeader::global(*peer, *asn, *bgp_id, secs, micros);
            bmp::peer_down(&pph, bmp::peer_down_reason::REMOTE_NO_NOTIFICATION, &[])
        }
        BmpEvent::RouteMonitor {
            peer,
            asn,
            bgp_id,
            update,
        } => {
            let pph = PerPeerHeader::global(*peer, *asn, *bgp_id, secs, micros);
            bmp::route_monitoring(&pph, update)
        }
        BmpEvent::Snapshot { events, .. } => events.iter().flat_map(encode_event).collect(),
    }
}

/// How a session with the station ended without an I/O error.
enum SessionEnd {
    /// The event channel closed: the BGP task is gone.
    Closed,
    /// Events were lost: start over on a new connection from a fresh snapshot.
    Resync,
}

/// Run the BMP client until the daemon stops: connect, send Initiation, bring the
/// station up to date, forward events, and reconnect on failure.
pub async fn run(cfg: BmpConfig, mut source: BmpSource) {
    loop {
        let backoff = match session(&cfg, &mut source).await {
            Ok(SessionEnd::Closed) => return,
            Ok(SessionEnd::Resync) => {
                warn!(station = %cfg.station, "BMP events were lost; resynchronising the station on a new connection");
                RESYNC_BACKOFF
            }
            Err(e) => {
                warn!(station = %cfg.station, error = %e, "BMP session ended; reconnecting");
                RECONNECT_BACKOFF
            }
        };
        sleep(backoff).await;
    }
}

/// One connection to the station: Initiation, a snapshot of the current state, then
/// live events until a write fails, the station hangs up, events are lost or the
/// channel closes.
///
/// Right after Initiation the session asks the BGP task for a snapshot by bumping the
/// request epoch, and discards every queued event until a snapshot answering that
/// request arrives: those events are already reflected in it. A later snapshot means
/// the BGP task dropped events for lack of queue space, so the station's view has a
/// gap; the session then terminates the connection rather than leave stale routes.
async fn session(cfg: &BmpConfig, source: &mut BmpSource) -> std::io::Result<SessionEnd> {
    let stream = timeout(CONNECT_TIMEOUT, TcpStream::connect(cfg.station))
        .await
        .map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "BMP connect timed out")
        })??;
    info!(station = %cfg.station, "BMP connected to monitoring station");
    let (mut reader, mut writer) = stream.into_split();
    write_message(
        &mut writer,
        &bmp::initiation(&cfg.sys_name, &cfg.sys_descr),
        WRITE_TIMEOUT,
    )
    .await?;
    let mut wanted = 0;
    source.requests.send_modify(|epoch| {
        *epoch += 1;
        wanted = *epoch;
    });
    let mut synced = false;
    let mut scratch = [0u8; 512];
    loop {
        let event = tokio::select! {
            event = source.rx.recv() => event,
            // A station sends nothing (RFC 7854 §3.3), so end-of-stream or an error
            // here means it is gone; notice now, not at the next write.
            read = reader.read(&mut scratch) => match read {
                Ok(0) => return Err(std::io::ErrorKind::UnexpectedEof.into()),
                Ok(_) => continue,
                Err(e) => return Err(e),
            },
        };
        let Some(event) = event else {
            // The channel closed (daemon shutting down): say goodbye cleanly.
            let goodbye = bmp::termination(TERMINATION_ADMIN_CLOSE);
            let _ = write_message(&mut writer, &goodbye, WRITE_TIMEOUT).await;
            return Ok(SessionEnd::Closed);
        };
        match event {
            BmpEvent::Snapshot { epoch, .. } if epoch < wanted => {} // an older request's
            BmpEvent::Snapshot { .. } if synced => {
                let goodbye = bmp::termination(TERMINATION_OUT_OF_RESOURCES);
                let _ = write_message(&mut writer, &goodbye, WRITE_TIMEOUT).await;
                return Ok(SessionEnd::Resync);
            }
            BmpEvent::Snapshot { events, .. } => {
                for event in &events {
                    write_message(&mut writer, &encode_event(event), WRITE_TIMEOUT).await?;
                }
                synced = true;
            }
            _ if !synced => {} // already part of the snapshot this session awaits
            event => write_message(&mut writer, &encode_event(&event), WRITE_TIMEOUT).await?,
        }
    }
}

async fn write_message<W: AsyncWrite + Unpin>(
    writer: &mut W,
    message: &[u8],
    deadline: Duration,
) -> std::io::Result<()> {
    timeout(deadline, writer.write_all(message))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "BMP write timed out"))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn non_reading_station_cannot_hold_a_bmp_write_forever() {
        // A full duplex transport reproduces socket backpressure deterministically.
        let (mut writer, _station) = tokio::io::duplex(64);
        let error = write_message(&mut writer, &[0; 65536], Duration::from_millis(25))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn healthy_station_receives_the_complete_message() {
        use tokio::io::AsyncReadExt;
        let (mut writer, mut station) = tokio::io::duplex(64);
        let reader = tokio::spawn(async move {
            let mut body = vec![0; 512];
            station.read_exact(&mut body).await.unwrap();
            body
        });
        write_message(&mut writer, &[42; 512], Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(reader.await.unwrap(), vec![42; 512]);
    }

    /// A fake monitoring station's view of one connection: the message types in
    /// arrival order and, per peer it was told is up, the IPv4 prefixes it holds.
    #[derive(Default)]
    struct StationView {
        types: Vec<u8>,
        peers: std::collections::BTreeMap<IpAddr, std::collections::BTreeSet<String>>,
    }

    impl StationView {
        fn apply(&mut self, message: &[u8]) {
            use wren_bgp::message::{AddPath, Message};
            let kind = message[5];
            self.types.push(kind);
            let body = &message[bmp::COMMON_HEADER_LEN..];
            let peer = || {
                let raw = &body[10..26];
                if body[1] & bmp::PEER_FLAG_V_IPV6 != 0 {
                    IpAddr::from(<[u8; 16]>::try_from(raw).unwrap())
                } else {
                    IpAddr::from(<[u8; 4]>::try_from(&raw[12..]).unwrap())
                }
            };
            match kind {
                bmp::msg_type::PEER_UP => {
                    self.peers.insert(peer(), Default::default());
                }
                bmp::msg_type::PEER_DOWN => {
                    self.peers.remove(&peer());
                }
                bmp::msg_type::ROUTE_MONITORING => {
                    let pdu = &body[bmp::PER_PEER_HEADER_LEN..];
                    let Ok(Message::Update(update)) =
                        Message::decode(pdu, true, AddPath::ipv4(false))
                    else {
                        panic!("Route Monitoring must carry an UPDATE");
                    };
                    let routes = self
                        .peers
                        .get_mut(&peer())
                        .expect("Route Monitoring only for a peer that is up");
                    for prefix in &update.withdrawn {
                        routes.remove(&prefix.to_string());
                    }
                    routes.extend(update.nlri.iter().map(ToString::to_string));
                }
                _ => {}
            }
        }

        /// The view as `(peer, sorted prefixes)` for comparison.
        fn routes(&self) -> Vec<(String, Vec<String>)> {
            self.peers
                .iter()
                .map(|(peer, routes)| (peer.to_string(), routes.iter().cloned().collect()))
                .collect()
        }
    }

    /// One connection accepted by the fake station.
    struct StationConn {
        stream: TcpStream,
        buf: Vec<u8>,
        view: StationView,
    }

    impl StationConn {
        async fn accept(listener: &tokio::net::TcpListener) -> StationConn {
            let (stream, _) = timeout(Duration::from_secs(5), listener.accept())
                .await
                .expect("the client connects")
                .unwrap();
            StationConn {
                stream,
                buf: Vec::new(),
                view: StationView::default(),
            }
        }

        /// Read and apply the next message; `false` once the client closed.
        async fn read_one(&mut self) -> bool {
            use tokio::io::AsyncReadExt;
            loop {
                if let Some((_, len)) = bmp::parse_common_header(&self.buf) {
                    if self.buf.len() >= len {
                        let message: Vec<u8> = self.buf.drain(..len).collect();
                        self.view.apply(&message);
                        return true;
                    }
                }
                let mut chunk = [0u8; 4096];
                let n = timeout(Duration::from_secs(5), self.stream.read(&mut chunk))
                    .await
                    .expect("the client keeps talking")
                    .unwrap();
                if n == 0 {
                    return false;
                }
                self.buf.extend_from_slice(&chunk[..n]);
            }
        }

        /// Read until the station holds exactly `want`.
        async fn until(&mut self, want: &[(&str, &[&str])]) {
            let want: Vec<(String, Vec<String>)> = want
                .iter()
                .map(|(peer, routes)| {
                    let mut routes: Vec<String> = routes.iter().map(|r| r.to_string()).collect();
                    routes.sort();
                    (peer.to_string(), routes)
                })
                .collect();
            while self.view.routes() != want {
                assert!(
                    self.read_one().await,
                    "connection closed at {:?}, want {want:?}",
                    self.view.routes()
                );
            }
        }
    }

    /// What the test asks the stand-in BGP coordinator to observe.
    enum Observe {
        Up(&'static str),
        Down(&'static str),
        Announce(&'static str, &'static str),
        Withdraw(&'static str, &'static str),
    }

    /// The part of the BGP coordinator that drives BMP: apply each batch of
    /// observations in one go (no yield in between, like one pass of the real
    /// loop), and act on resynchronisation wake-ups.
    async fn coordinator(
        mut feed: crate::bmp_feed::BmpFeed,
        mut link: crate::bmp_feed::BmpLink,
        mut batches: tokio::sync::mpsc::UnboundedReceiver<Vec<Observe>>,
    ) {
        use wren_bgp::attr::{Origin, PathAttribute};
        use wren_bgp::message::Update;
        loop {
            tokio::select! {
                batch = batches.recv() => {
                    let Some(batch) = batch else { return };
                    for observed in batch {
                        match observed {
                            Observe::Up(peer) => feed.peer_up(PeerUp {
                                peer: peer.parse().unwrap(),
                                asn: 65001,
                                bgp_id: "192.0.2.9".parse().unwrap(),
                                local_addr: "192.0.2.254".parse().unwrap(),
                                local_port: 179,
                                remote_port: 40000,
                                sent_open: Vec::new(),
                                received_open: Vec::new(),
                            }),
                            Observe::Down(peer) => feed.peer_down(peer.parse().unwrap()),
                            Observe::Announce(peer, prefix) => feed.route_monitor(
                                peer.parse().unwrap(),
                                &Update {
                                    attributes: vec![
                                        PathAttribute::Origin(Origin::Igp),
                                        PathAttribute::AsPath(Vec::new()),
                                        PathAttribute::NextHop(peer.parse().unwrap()),
                                    ],
                                    nlri: vec![prefix.parse().unwrap()],
                                    ..Update::default()
                                },
                            ),
                            Observe::Withdraw(peer, prefix) => feed.route_monitor(
                                peer.parse().unwrap(),
                                &Update {
                                    withdrawn: vec![prefix.parse().unwrap()],
                                    ..Update::default()
                                },
                            ),
                        }
                    }
                }
                wake = link.wake(feed.is_dirty()) => feed.on_wake(wake),
            }
        }
    }

    /// A fake station on loopback, a BMP client connected to it and a stand-in
    /// coordinator behind a queue of `capacity` events.
    async fn monitored(
        capacity: usize,
    ) -> (
        tokio::net::TcpListener,
        tokio::sync::mpsc::UnboundedSender<Vec<Observe>>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (feed, link, source) = crate::bmp_feed::channel(capacity);
        let (observe, batches) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(coordinator(feed, link, batches));
        let cfg = BmpConfig {
            station: listener.local_addr().unwrap(),
            sys_name: "wren".into(),
            sys_descr: "test".into(),
        };
        let client = tokio::spawn(run(cfg, source));
        (listener, observe, client)
    }

    #[tokio::test]
    async fn a_reconnecting_station_gets_peer_up_and_the_full_adj_rib_in() {
        let (listener, observe, client) = monitored(16).await;
        let mut first = StationConn::accept(&listener).await;
        observe
            .send(vec![
                Observe::Up("192.0.2.1"),
                Observe::Announce("192.0.2.1", "10.1.0.0/24"),
                Observe::Announce("192.0.2.1", "10.2.0.0/24"),
            ])
            .unwrap();
        first
            .until(&[("192.0.2.1", &["10.1.0.0/24", "10.2.0.0/24"])])
            .await;
        // The station goes away; more happens before it is back.
        drop(first);
        observe
            .send(vec![
                Observe::Up("192.0.2.2"),
                Observe::Announce("192.0.2.2", "10.3.0.0/24"),
                Observe::Withdraw("192.0.2.1", "10.2.0.0/24"),
                Observe::Up("192.0.2.3"),
                Observe::Down("192.0.2.3"),
            ])
            .unwrap();
        // The new connection starts with Initiation, then Peer Up and the routes
        // learned while the old connection was still up.
        let mut second = StationConn::accept(&listener).await;
        second
            .until(&[
                ("192.0.2.1", &["10.1.0.0/24"]),
                ("192.0.2.2", &["10.3.0.0/24"]),
            ])
            .await;
        assert_eq!(second.view.types[0], bmp::msg_type::INITIATION);
        assert_eq!(second.view.types[1], bmp::msg_type::PEER_UP);
        // Shutting the coordinator down closes the session cleanly.
        drop(observe);
        while second.read_one().await {}
        assert_eq!(second.view.types.last(), Some(&bmp::msg_type::TERMINATION));
        timeout(Duration::from_secs(5), client)
            .await
            .expect("the client stops with the coordinator")
            .unwrap();
    }

    #[tokio::test]
    async fn a_lost_withdrawal_resynchronises_the_station() {
        // Room for two queued events: a burst of four overflows it.
        let (listener, observe, _client) = monitored(2).await;
        let mut first = StationConn::accept(&listener).await;
        // One event at a time until the burst: the connection's initial snapshot may
        // still occupy a queue slot, and only the burst is meant to overflow.
        observe.send(vec![Observe::Up("192.0.2.1")]).unwrap();
        first.until(&[("192.0.2.1", &[])]).await;
        observe
            .send(vec![Observe::Announce("192.0.2.1", "10.1.0.0/24")])
            .unwrap();
        first.until(&[("192.0.2.1", &["10.1.0.0/24"])]).await;
        observe
            .send(vec![Observe::Announce("192.0.2.1", "10.2.0.0/24")])
            .unwrap();
        first
            .until(&[("192.0.2.1", &["10.1.0.0/24", "10.2.0.0/24"])])
            .await;
        // The withdrawal and the announce after it do not fit the queue.
        observe
            .send(vec![
                Observe::Announce("192.0.2.1", "10.3.0.0/24"),
                Observe::Announce("192.0.2.1", "10.4.0.0/24"),
                Observe::Withdraw("192.0.2.1", "10.2.0.0/24"),
                Observe::Announce("192.0.2.1", "10.5.0.0/24"),
            ])
            .unwrap();
        // The station is told the stream broke, rather than keeping 10.2.0.0/24…
        while first.read_one().await {}
        assert_eq!(first.view.types.last(), Some(&bmp::msg_type::TERMINATION));
        // …and the next connection converges on the coordinator's state.
        let mut second = StationConn::accept(&listener).await;
        second
            .until(&[(
                "192.0.2.1",
                &["10.1.0.0/24", "10.3.0.0/24", "10.4.0.0/24", "10.5.0.0/24"],
            )])
            .await;
        // Live events flow again on the new connection.
        observe
            .send(vec![Observe::Withdraw("192.0.2.1", "10.1.0.0/24")])
            .unwrap();
        second
            .until(&[("192.0.2.1", &["10.3.0.0/24", "10.4.0.0/24", "10.5.0.0/24"])])
            .await;
    }
}

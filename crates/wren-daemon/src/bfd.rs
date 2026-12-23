//! # The BFD socket runner (RFC 5880, RFC 5881, RFC 5883)
//!
//! The async transport and timer driver that turns the pure [`wren_bfd::Session`]
//! state machines into live BFD speakers. The protocol *decisions* live in
//! `wren-bfd` (the Control-packet codec and the §6.8.6 FSM); this module does only
//! the I/O and timekeeping the FSM can't:
//!
//! * opens the sockets a session needs (see [`bfd_net`](crate::bfd_net)): a receive socket
//!   on the BFD Control port, **3784** for single-hop and **4784** for multihop sessions,
//!   shared by all sessions of that kind in the same VRF, and a transmit socket of its own, sending with TTL / hop limit 255. One that cannot be
//!   opened yet, for want of a route or of the VRF, is tried again with every packet due;
//! * discards a packet that did not arrive with 255, or not on the interface its peer is
//!   connected to: it was not sent by a neighbour on the link (RFC 5881 §5, §9). For a
//!   multihop session the TTL has a configurable minimum instead, and the packet must be
//!   addressed to the session's local address (RFC 5883 §4.1);
//! * demultiplexes received packets to a session by the source address and the VRF, or, for
//!   an IPv6 link-local peer, the receiving interface, which is exactly how OSPFv3
//!   identifies its neighbours, and a multihop session by the local address as well;
//! * decides which kind of session a peer gets where the protocol leaves it open (see
//!   [`bfd_path`](crate::bfd_path)), as long as the session is not Up;
//! * drives each session's transmit timer (jittered, sub-second once Up) and its
//!   detection timer (Detect Mult × the negotiated receive interval);
//! * reports a session going **down** (after it had come up) to the protocols that
//!   subscribed to it, so they tear their adjacency to that peer down at once
//!   rather than waiting for a hold / dead timer.
//!
//! Sessions are **dynamic and multi-consumer**: a protocol [registers](BfdCommand)
//! a peer (BGP statically at startup, the OSPF IGPs as a neighbour reaches Full and
//! leaves it), and the runner creates the session on first registration and tears
//! it down when the last subscriber deregisters. A peer shared by two protocols has
//! one session; both are notified when it fails.
//!
//! Scope: single-hop asynchronous mode, **IPv4 and IPv6**, no authentication, no
//! Echo — the configuration that drives routing-protocol failover.

use std::collections::hash_map::RandomState;
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::hash::{BuildHasher, Hasher};
use std::io::{self, ErrorKind};
use std::mem;
use std::net::{IpAddr, SocketAddr, UdpSocket};

use anyhow::Result;
use tokio::sync::mpsc;
use tokio::time::{sleep_until, Duration, Instant};
use tracing::{debug, error, info, warn};

use wren_core::RT_TABLE_MAIN;

use wren_bfd::{AuthConfig, AuthState, ControlPacket, Diag, Session, SessionConfig, State};

use crate::bfd_echo::{self, EchoSock, ECHO_PORT};
use crate::bfd_net::{Net, Source, SENT_TTL};
use crate::bfd_path::{is_link_local, Hops, PathOptions, Reach, SessionKey, Target};
use crate::bfd_rx::Received;
use crate::metrics;

/// How often at most discarded packets are logged. Whoever can send them must not be able
/// to fill the log as well; the counts in `show bfd` stay exact.
const DISCARD_LOG_INTERVAL: Duration = Duration::from_secs(60);

/// How many of the last Echoes sent may still come back. Generous, as a long path can hold
/// many: what keeps a guess out is the random start of the sequence, not a short window.
const ECHO_WINDOW: u64 = 1024;

/// How soon the runner retries a Down notification that a subscriber's full queue
/// refused. Short against every consumer's own failure timers (BFD exists to beat
/// them), long enough that a subscriber which stays behind does not spin the runner.
const DOWN_RETRY: Duration = Duration::from_millis(10);

/// How long a session that is not Up keeps its transmit socket. A little less than the
/// shortest interval at which it sends of its own accord, so that this opens it again, and
/// a peer that makes us answer more often does not.
const REOPEN_AFTER: Duration = Duration::from_millis(700);

/// How long to wait at most before the socket of a multihop session is opened again, after a
/// second, then two. Its routes and addresses can be missing for as long as a routing protocol
/// takes to come up.
const MAX_REOPEN_PAUSE: Duration = Duration::from_secs(4);

/// How many packets tell a peer that a session was removed. One is enough, and a peer that
/// gets none of them runs into its detection time, as if nothing had been sent.
const GOODBYES: u8 = 3;

/// The resolved BFD configuration handed to the runner: just the shared session
/// timing, since sessions are created dynamically by registration.
pub struct BfdConfig {
    /// The timing of single-hop sessions, from `[bfd]`.
    pub session: SessionConfig,
    /// The timing of multihop sessions, from `[bfd.multihop]`.
    pub multihop: SessionConfig,
    /// Optional shared authentication (RFC 5880 §6.7) applied to every session. When
    /// set, every packet carries an Authentication Section and a received packet must
    /// pass verification; the peer must be configured with the same type and key.
    pub auth: Option<AuthConfig>,
    /// Optional Echo function (RFC 5880 §6.4): when set, every IPv4 session also runs
    /// (single-hop ones: RFC 5883 §3 rules it out for others) looped-back Echo packets through the neighbour's forwarding plane, declaring the
    /// session down (with diagnostic Echo Function Failed) if they stop returning.
    pub echo: Option<EchoParams>,
}

/// The BFD Echo timing (RFC 5880 §6.4), shared by every session.
#[derive(Clone, Copy)]
pub struct EchoParams {
    /// The interval between transmitted Echo packets, in microseconds.
    pub interval_us: u64,
    /// The detect multiplier: the session fails if no Echo returns for this many
    /// Echo intervals.
    pub detect_mult: u8,
}

/// Which protocol a BFD subscription belongs to, so one peer can be tracked by
/// several protocols at once and deregistered independently.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum BfdConsumer {
    /// A BGP neighbour (`[[bgp.neighbor]] bfd = true`).
    Bgp,
    /// An OSPFv2 neighbour (`[ospf] bfd = true`). Only constructed when the OSPFv2
    /// engine is compiled in.
    #[cfg_attr(not(feature = "ospf"), allow(dead_code))]
    Ospf,
    /// An OSPFv3 neighbour (`[ospf3] bfd = true`). Only constructed when the OSPFv3
    /// engine is compiled in.
    #[cfg_attr(not(feature = "ospf3"), allow(dead_code))]
    Ospf3,
    /// An IS-IS neighbour (`[isis] bfd = true`). Only constructed when the IS-IS
    /// engine is compiled in.
    #[cfg_attr(not(feature = "isis"), allow(dead_code))]
    Isis,
    /// A RIP gateway (`[rip] bfd = true`). Only constructed when the RIP engine is
    /// compiled in.
    #[cfg_attr(not(feature = "rip"), allow(dead_code))]
    Rip,
    /// A Babel neighbour (`[babel] bfd = true`). Only constructed when the Babel
    /// engine is compiled in.
    #[cfg_attr(not(feature = "babel"), allow(dead_code))]
    Babel,
}

/// A registration command from a protocol to the BFD engine.
pub enum BfdCommand {
    /// Track `peer` for `consumer`, notifying `notify` with the session's key when
    /// the session goes down (after having come up). Creates the session if new;
    /// adds the subscriber if the session already exists.
    Register {
        /// The peer's address (the session's transmit target and demux key).
        peer: IpAddr,
        /// The interface index for an IPv6 link-local peer, `0` otherwise.
        scope_id: u32,
        /// The routing table of the VRF the peer is in, `RT_TABLE_MAIN` for the default one.
        table: u32,
        /// Which protocol is subscribing.
        consumer: BfdConsumer,
        /// Where to report this peer going down. The address alone does not say which one
        /// it was: another interface can have the same link-local one, another VRF any.
        notify: mpsc::Sender<Target>,
        /// A per-session authentication override (RFC 5880 §6.7) — e.g. a distinct key
        /// per BGP neighbour. `None` falls back to the global `[bfd]` key. Only honoured
        /// when the session is first created or by the protocol that created it; a session
        /// shared by several subscribers keeps the key of whichever created it.
        auth: Option<AuthConfig>,
        /// The kind of session and its limits. Registering again changes them; only another
        /// kind, local address or key starts the session over.
        path: PathOptions,
    },
    /// Stop tracking `peer` for `consumer`. The session is torn down once no
    /// protocol subscribes to it any more.
    Deregister {
        /// The peer's address.
        peer: IpAddr,
        /// The interface index for an IPv6 link-local peer, `0` otherwise.
        scope_id: u32,
        /// The routing table of the VRF the peer is in, `RT_TABLE_MAIN` for the default one.
        table: u32,
        /// The local address it was registered with.
        local: Option<IpAddr>,
        /// Which protocol is unsubscribing.
        consumer: BfdConsumer,
    },
    /// The protocol talks to `peer` from address `local`. A multihop session without a
    /// configured local address uses it: that is where the peer expects BFD to come from.
    LocalAddress {
        /// The peer's address.
        peer: IpAddr,
        /// The routing table of the VRF the peer is in.
        table: u32,
        /// Our address towards it.
        local: IpAddr,
    },
}

/// A `show bfd` query, answered by the BFD task out of the sessions it owns.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BfdQuery {
    /// The live sessions and their current state.
    Sessions,
    /// The same as Prometheus metrics.
    Metrics,
}

/// A control-socket query plus the channel to answer it on.
pub type BfdQueryRequest = crate::query::QueryRequest<BfdQuery>;

/// A protocol's interest in a session.
struct Subscriber {
    /// Where to report the peer going down.
    notify: mpsc::Sender<Target>,
    /// What it asked for.
    path: PathOptions,
    /// The key it asked for, or the global one.
    auth: Option<AuthConfig>,
}

/// One peer's live session: the FSM, its transmit socket, the timer deadlines the
/// runner maintains, and the protocols subscribed to its down notifications.
struct PeerSession {
    peer: IpAddr,
    sess: Session,
    /// Per-session authentication state (RFC 5880 §6.7), `None` for an unauthenticated
    /// session. Holds the transmit/receive sequence numbers, so it lives per peer.
    auth: Option<AuthState>,
    /// Until when the neighbour's last sequence number counts, see
    /// [`AuthState::forget_sequence`].
    auth_seq_until: Option<Instant>,
    /// The local address in use, `None` before the first transmit socket.
    local: Option<IpAddr>,
    /// The local address the protocol uses towards the peer, if it has told.
    learned: Option<IpAddr>,
    /// The transmit socket, `None` until it can be opened.
    tx: Option<UdpSocket>,
    /// Its source port, kept for the life of the session (RFC 5881 §4); `0` before the
    /// first one.
    tx_port: u16,
    /// When it was opened, or that was tried, last.
    tx_opened: Option<Instant>,
    /// How many attempts to open it have failed since the last one that did not.
    tx_failures: u32,
    /// When to transmit the next Control packet.
    next_tx: Instant,
    /// When the last Control packet was transmitted; a changed transmit interval counts
    /// from here. `None` until the first one.
    last_tx: Option<Instant>,
    /// When the session fails if no packet arrives; `None` until the neighbour is
    /// first heard (detection is not armed before then).
    detect_deadline: Option<Instant>,
    /// The protocol whose key it uses.
    creator: BfdConsumer,
    /// The protocols to notify when this session goes down, by consumer.
    subscribers: HashMap<BfdConsumer, Subscriber>,
    /// The subscribers still owed a Down: their queue was full when the session fell.
    /// The runner retries them every [`DOWN_RETRY`] until the notification lands, so a
    /// transition is never lost to a momentarily busy consumer. A set, so a session
    /// that flaps while a Down is still owed owes it once — bounded by the number of
    /// sessions times consumers, however long a subscriber stays behind.
    pending_down: HashSet<BfdConsumer>,
    /// The Echo function state (RFC 5880 §6.4), `None` unless Echo is enabled and the
    /// peer is IPv4 with a resolvable egress interface.
    echo: Option<EchoState>,
}

impl PeerSession {
    /// The lowest TTL its packets may arrive with, if it is a multihop session.
    fn min_ttl(&self) -> u8 {
        let limits = self.subscribers.values().map(|s| s.path.min_ttl);
        limits.max().unwrap_or(1)
    }
}

/// A session nobody subscribes to any more, until its peer has been told.
struct Leaving {
    s: PeerSession,
    /// How many packets are still to be sent, and how far apart.
    left: u8,
    interval: Duration,
}

/// What is opened for a session before it can send.
struct Opened {
    tx: UdpSocket,
    echo: Option<EchoState>,
}

/// Why a Control packet addressed to a session was discarded before it was looked at.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Discard {
    /// The TTL / Hop Limit was not 255: it came from beyond the link (RFC 5881 §5).
    Ttl,
    /// It arrived on an interface other than the one the peer is connected to, or for a
    /// multihop session in another VRF.
    Interface,
    /// The TTL / Hop Limit was below the minimum of a multihop session.
    LowTtl,
    /// It was not addressed to the local address of the multihop session.
    Address,
}

/// The discarded packets since the engine started, and when they were last logged.
#[derive(Default)]
struct Discards {
    ttl: u64,
    interface: u64,
    low_ttl: u64,
    address: u64,
    last_log: Option<Instant>,
}

impl Discards {
    /// Count one, and log it unless one was logged less than [`DISCARD_LOG_INTERVAL`] ago.
    /// Returns whether it was logged.
    fn note(&mut self, why: Discard, peer: IpAddr, rx: &Received) -> bool {
        match why {
            Discard::Ttl => self.ttl += 1,
            Discard::Interface => self.interface += 1,
            Discard::LowTtl => self.low_ttl += 1,
            Discard::Address => self.address += 1,
        }
        let now = Instant::now();
        if self
            .last_log
            .is_some_and(|t| now.duration_since(t) < DISCARD_LOG_INTERVAL)
        {
            return false;
        }
        self.last_log = Some(now);
        let reason = match why {
            Discard::Ttl => "TTL is not 255, so not sent by a neighbour on the link",
            Discard::Interface => "not the interface the peer is connected to",
            Discard::LowTtl => "TTL is below the minimum for this multihop peer",
            Discard::Address => "not sent to the local address of the multihop session",
        };
        warn!(%peer, reason, ttl = ?rx.ttl, ifindex = ?rx.ifindex, dst = ?rx.dst, discarded = self.total(), "BFD packet discarded");
        true
    }

    /// All of them.
    fn total(&self) -> u64 {
        self.ttl + self.interface + self.low_ttl + self.address
    }
}

/// Per-session BFD Echo state: where to send the looped packets, the sequence, and
/// when the last one returned. Echo runs only while the session is Up.
struct EchoState {
    /// The egress interface index (for the AF_PACKET send).
    ifindex: u32,
    /// The egress interface name (for the IPv4 ARP-table neighbour-MAC lookup).
    ifname: String,
    /// Our address on that interface — the Echo packet's source and destination, so the
    /// neighbour loops it back to us. Its family (v4/v6) selects the packet builder and
    /// the Echo socket used to transmit.
    our_ip: IpAddr,
    /// The neighbour's MAC, resolved lazily from the kernel neighbour cache once known.
    dst_mac: Option<[u8; 6]>,
    /// The next Echo sequence number to send. It starts at a random number, so that
    /// nobody who does not see the Echoes can send one that is outstanding.
    seq: u64,
    /// When to transmit the next Echo packet.
    next_tx: Instant,
    /// When an Echo last returned. `None` until the first one loops back; detection is
    /// not armed before then (so an Echo path that never works does not tear a
    /// Control-healthy session down).
    last_rx: Option<Instant>,
    /// The Echo timing parameters.
    params: EchoParams,
}

impl EchoState {
    /// The Echo detection time: no return within this window fails the session.
    fn detect_us(&self) -> u64 {
        self.params.interval_us * self.params.detect_mult as u64
    }

    /// Whether a received Echo is one of ours that the neighbour returned: from and to our
    /// address, on the link it went out on, with at most the one hop it takes to loop it,
    /// and one of those still outstanding. The neighbour's own Echoes, which pass us too,
    /// can carry the same discriminator.
    fn is_ours(&self, pkt: &bfd_echo::Echo, ifindex: u32) -> bool {
        let age = self.seq.wrapping_sub(pkt.seq);
        ifindex == self.ifindex
            && pkt.src == self.our_ip
            && pkt.dst == self.our_ip
            && pkt.ttl >= bfd_echo::MIN_RETURNED_TTL
            && (1..=ECHO_WINDOW).contains(&age)
    }
}

/// A flat snapshot of one session for the (pure) `show bfd` renderer.
struct SessionInfo {
    peer: IpAddr,
    state: State,
    local_discr: u32,
    remote_discr: u32,
    tx_ms: u64,
    detect_ms: u64,
    /// The local diagnostic (the reason for the last state change, RFC 5880 §4.1).
    diag: Diag,
    /// Whether the Echo function is running for this session.
    echo: bool,
    /// The routing table of its VRF, `None` for a link-local peer, whose interface says it.
    table: Option<u32>,
    hops: Hops,
    /// Whether its packets are authenticated.
    auth: bool,
    /// The lowest TTL / Hop Limit a packet may arrive with.
    min_ttl: u8,
    /// The local address, once there is one.
    local: Option<IpAddr>,
}

/// Run the BFD engine until the daemon shuts down: create a session per registered
/// peer, drive them, and notify subscribers when a session that had come up fails.
pub async fn run(
    cfg: BfdConfig,
    mut register: mpsc::Receiver<BfdCommand>,
    mut queries: mpsc::Receiver<BfdQueryRequest>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    // Sessions are created on registration.
    let mut sessions: HashMap<SessionKey, PeerSession> = HashMap::new();
    let mut peers = Peers::default();
    let mut leaving: HashMap<SessionKey, Leaving> = HashMap::new();
    let mut discards = Discards::default();
    let mut net = Net::new();

    // The shared Echo sockets (RFC 5880 §6.4), opened only when Echo is configured — one
    // per family, since an AF_PACKET socket delivers only frames of its bound ethertype.
    // A failure to open (e.g. no CAP_NET_RAW) disables that family's Echo but leaves
    // Control running.
    let (echo_sock, echo_sock6) = match cfg.echo {
        Some(_) => {
            let v4 = match bfd_echo::EchoSock::open() {
                Ok(s) => Some(s),
                Err(e) => {
                    warn!(error = %e, "BFD Echo (IPv4) could not open its socket; disabled");
                    None
                }
            };
            let v6 = match bfd_echo::EchoSock::open_v6() {
                Ok(s) => Some(s),
                Err(e) => {
                    warn!(error = %e, "BFD Echo (IPv6) could not open its socket; disabled");
                    None
                }
            };
            info!(
                ipv4 = v4.is_some(),
                ipv6 = v6.is_some(),
                "BFD Echo enabled (UDP {ECHO_PORT})"
            );
            (v4, v6)
        }
        None => (None, None),
    };

    let mut buf = [0u8; 128];
    loop {
        let before = sessions.len();
        let mut has_ended = false;
        // Wake at the nearest of every session's transmit and detection deadlines.
        let goodbyes = leaving.values().map(|l| l.s.next_tx);
        let wake = goodbyes.chain(next_wakeup(&sessions)).min();
        let timer = async move {
            match wake {
                Some(w) => sleep_until(w).await,
                None => std::future::pending::<()>().await,
            }
        };
        tokio::pin!(timer);

        tokio::select! {
            // Graceful shutdown (M10): BFD has no goodbye packet; peers detect
            // loss on their own det-mult timeout. Exit cleanly.
            _ = shutdown.changed() => {
                info!("BFD shutting down");
                return Ok(());
            }
            r = net.recv(&mut buf) => {
                if let Ok((arrival, rx)) = r {
                    on_datagram(&mut sessions, &mut discards, &buf[..rx.len], arrival, &rx, &mut |key, ifindex| {
                        net.may_arrive(key, ifindex)
                    });
                }
            }
            r = echo_recv_opt(&echo_sock) => {
                if let Some((pkt, ifindex)) = r {
                    on_echo_receive(&mut sessions, &pkt, ifindex);
                }
            }
            r = echo_recv_opt(&echo_sock6) => {
                if let Some((pkt, ifindex)) = r {
                    on_echo_receive(&mut sessions, &pkt, ifindex);
                }
            }
            () = &mut timer => {}
            Some(cmd) = register.recv() => {
                let ended = handle_command(&mut sessions, &mut peers, &cfg, &mut net, cmd);
                has_ended = ended.is_some();
                leaving.extend(ended.and_then(|(key, s)| Some((key, leave(s)?))));
            }
            Some(req) = queries.recv() => {
                let resp = match req.query {
                    BfdQuery::Sessions => {
                        render_bfd_sessions(&snapshot(&sessions)) + &render_discards(&discards)
                    }
                    BfdQuery::Metrics => render_metrics(&snapshot(&sessions), &discards),
                };
                let _ = req.respond.send(resp);
            }
        }

        // Forget the subscriptions of engine generations that have ended, then service
        // every session: fire detection timeouts, then due transmits.
        retire_gone_subscribers(&mut sessions);
        has_ended |= sessions.len() < before;
        has_ended |= place_again(&mut sessions, &mut peers, &cfg, &mut net);
        if has_ended {
            net.close_unused(sessions.keys().copied());
        }
        service(&mut sessions, &mut |key, from| {
            let tx = net.open(key, from)?;
            if key.hops == Hops::Multi {
                return Ok(Opened { tx, echo: None });
            }
            let to = key.to;
            // Without a socket to send them on, Echoes would be due for ever.
            let echo = family(to.peer, &echo_sock, &echo_sock6)
                .and(cfg.echo)
                .and_then(|params| echo_state(params, to, &mut net));
            Ok(Opened { tx, echo })
        });
        say_goodbye(&mut leaving, &sessions);
        // Then the Echo function: transmit due Echo packets and fail any session whose
        // looped-back Echo stopped returning.
        service_echo(&mut sessions, &echo_sock, &echo_sock6).await;
    }
}

/// Receive a looped-back Echo packet, or block forever when Echo is not enabled (so
/// its `select!` branch simply never fires).
async fn echo_recv_opt(sock: &Option<EchoSock>) -> Option<(Vec<u8>, u32)> {
    match sock {
        Some(s) => s.recv().await.ok(),
        None => std::future::pending().await,
    }
}

/// Fold a looped-back Echo packet into the session that sent it: match it to the
/// session by the local discriminator carried in the payload and (re)arm its Echo
/// detection by recording the receipt time, if it [is ours](EchoState::is_ours).
fn on_echo_receive(sessions: &mut HashMap<SessionKey, PeerSession>, pkt: &[u8], ifindex: u32) {
    let Some(pkt) = bfd_echo::parse_echo(pkt) else {
        return;
    };
    for s in sessions.values_mut() {
        if s.sess.local_discr() == pkt.discr {
            if let Some(echo) = s.echo.as_mut().filter(|e| e.is_ours(&pkt, ifindex)) {
                echo.last_rx = Some(Instant::now());
                debug!(peer = %s.peer, discr = pkt.discr, "BFD Echo returned");
            }
            return;
        }
    }
}

/// The Echo half of the service loop: for every Up session with Echo enabled, fail it
/// if the looped Echo stopped returning, otherwise transmit a due Echo packet. Echo
/// runs only while Up; a session not Up has its Echo detection reset.
async fn service_echo(
    sessions: &mut HashMap<SessionKey, PeerSession>,
    echo_sock: &Option<EchoSock>,
    echo_sock6: &Option<EchoSock>,
) {
    if echo_sock.is_none() && echo_sock6.is_none() {
        return;
    }
    let now = Instant::now();
    for (key, s) in sessions.iter_mut() {
        if s.echo.is_none() {
            continue;
        }
        let up = s.sess.state() == State::Up;
        // Detection (read/reset the Echo state without touching the FSM yet).
        let failed = {
            let echo = s.echo.as_mut().expect("checked is_some above");
            if !up {
                echo.last_rx = None;
                false
            } else if let Some(last) = echo.last_rx {
                if now.duration_since(last) > Duration::from_micros(echo.detect_us()) {
                    echo.last_rx = None;
                    true
                } else {
                    false
                }
            } else {
                false
            }
        };
        if failed {
            if let Some(t) = s.sess.on_echo_timeout() {
                warn!(peer = %s.peer, "BFD Echo failed; session down");
                s.detect_deadline = None;
                s.next_tx = now; // advertise the Down state at once
                if t.from == State::Up {
                    notify_down(key.to, s);
                }
            }
            continue;
        }
        if !up {
            continue;
        }
        // Transmit a due Echo packet, resolving the neighbour MAC lazily. The socket and
        // packet builder are chosen by the peer's family; a family whose Echo socket did
        // not open is skipped.
        let discr = s.sess.local_discr();
        let peer = s.peer;
        let echo = s.echo.as_mut().expect("checked is_some above");
        if now < echo.next_tx {
            continue;
        }
        let Some(sock) = family(peer, echo_sock, echo_sock6) else {
            continue;
        };
        if echo.dst_mac.is_none() {
            // Resolving the neighbour MAC hits the kernel neighbour cache (a blocking
            // /proc read for IPv4, a blocking netlink dump for IPv6). Run it on the
            // blocking pool so it never stalls this Echo loop, whose whole purpose is
            // sub-second liveness detection for *every* session (review finding M9).
            // Once resolved the MAC is cached, so this happens only until the entry
            // completes.
            let ifname = echo.ifname.clone();
            let ifindex = echo.ifindex;
            echo.dst_mac = tokio::task::spawn_blocking(move || match peer {
                IpAddr::V4(v4) => bfd_echo::neighbor_mac(&ifname, v4),
                IpAddr::V6(v6) => bfd_echo::neighbor_mac_v6(ifindex, v6),
            })
            .await
            .ok()
            .flatten();
        }
        let Some(dst) = echo.dst_mac else {
            // The neighbour entry is not yet complete; retry on the next interval.
            debug!(%peer, ifname = %echo.ifname, "BFD Echo: neighbour MAC not yet resolved");
            echo.next_tx = now + Duration::from_micros(echo.params.interval_us);
            continue;
        };
        let pkt = match echo.our_ip {
            IpAddr::V4(v4) => bfd_echo::build_echo(v4, discr, echo.seq),
            IpAddr::V6(v6) => bfd_echo::build_echo_v6(v6, discr, echo.seq),
        };
        let ifindex = echo.ifindex;
        echo.seq = echo.seq.wrapping_add(1);
        echo.next_tx = now + Duration::from_micros(echo.params.interval_us);
        let r = sock.send(&pkt, dst, ifindex).await;
        debug!(%peer, ifindex, ok = r.is_ok(), "BFD Echo sent");
    }
}

/// The session a datagram that was received in the VRF of `table`, on the port for sessions
/// of kind `hops`, is for; an error if there is one with the sender, but it uses another
/// local address, and `None` if there is none. The interface of a link-local source is the
/// receiving one: `sin6_scope_id` is that of the VRF device if it is in a VRF.
fn session_of(
    sessions: &HashMap<SessionKey, PeerSession>,
    (table, hops): (u32, Hops),
    rx: &Received,
) -> Option<Result<SessionKey, Discard>> {
    let scope = match rx.src {
        SocketAddr::V4(_) => 0,
        SocketAddr::V6(a) => rx.ifindex.unwrap_or(a.scope_id()),
    };
    let to = Target::new(rx.src.ip(), scope, table);
    let has = |key: &SessionKey| sessions.contains_key(key);
    if hops == Hops::Single {
        return Some(SessionKey::single_hop(to)).filter(has).map(Ok);
    }
    let configured = SessionKey::multihop(to, rx.dst);
    if rx.dst.is_some() && has(&configured) {
        return Some(Ok(configured));
    }
    let any = SessionKey::multihop(to, None);
    match sessions.get(&any) {
        Some(s) if s.local.is_some() && s.local == rx.dst => Some(Ok(any)),
        Some(_) => Some(Err(Discard::Address)),
        None => {
            let mut others = sessions.keys();
            let other = others.any(|k| k.to == to && k.hops == Hops::Multi);
            other.then_some(Err(Discard::Address))
        }
    }
}

/// A discriminator no other session uses. It is random (RFC 5880 §6.3, §9), so that packets
/// meant for an earlier session do not name it. That does not keep a forged Down out: one
/// that names nobody is accepted in any state (§6.8.6). Only authentication does.
fn new_discriminator(sessions: &HashMap<SessionKey, PeerSession>) -> u32 {
    loop {
        let discr = random_u32();
        let taken = |s: &PeerSession| s.sess.local_discr() == discr;
        if discr != 0 && !sessions.values().any(taken) {
            return discr;
        }
    }
}

/// Forget the sequence number of the neighbour of `key` once it no longer counts at `now`. A
/// recording of its packets is accepted from then on. So that it cannot bring the session Up,
/// the session gets another discriminator, which those packets do not name. It keeps the old
/// one until then: while its own session is Up, BIRD takes a Down only from the one it knows.
fn forget_sequence(sessions: &mut HashMap<SessionKey, PeerSession>, key: SessionKey, now: Instant) {
    let is_over = |s: &PeerSession| s.auth_seq_until.is_some_and(|until| now >= until);
    if !sessions.get(&key).is_some_and(is_over) {
        return;
    }
    let discr = new_discriminator(sessions);
    let Some(s) = sessions.get_mut(&key) else {
        return;
    };
    s.auth_seq_until = None;
    let Some(auth) = &mut s.auth else { return };
    auth.forget_sequence();
    if s.sess.state() != State::Up {
        s.sess.set_local_discr(discr);
        // A neighbour that is back still names the old one.
        s.next_tx = now;
    }
}

fn random_u32() -> u32 {
    match wren_ha::random::<4>() {
        Ok(bytes) => u32::from_ne_bytes(bytes),
        // Seeded by the system as well, if at another time.
        Err(_) => RandomState::new().build_hasher().finish() as u32,
    }
}

/// What is known about the peers apart from their sessions, which come and go.
#[derive(Default)]
struct Peers {
    /// The local address of the BGP session, see [`BfdCommand::LocalAddress`].
    local: HashMap<Target, IpAddr>,
    /// What the log has a [warning](warn_of_weakness) about already.
    warned: HashSet<(Target, Hops, BfdConsumer)>,
}

/// What the placement of sessions has to know about the network.
trait Network {
    /// The table that stands for a configured one, see [`Net::table`].
    fn table(&self, table: u32) -> u32;
    /// See [`Net::connected`].
    fn connected(&mut self, to: Target) -> Option<bool>;
}

impl Network for Net {
    fn table(&self, table: u32) -> u32 {
        Net::table(self, table)
    }

    fn connected(&mut self, to: Target) -> Option<bool> {
        Net::connected(self, to)
    }
}

/// Apply a registration command: create, extend or change a session on Register, shrink or
/// remove it on Deregister. Returns the session that this ended, if any.
fn handle_command(
    sessions: &mut HashMap<SessionKey, PeerSession>,
    peers: &mut Peers,
    cfg: &BfdConfig,
    net: &mut impl Network,
    cmd: BfdCommand,
) -> Option<(SessionKey, PeerSession)> {
    match cmd {
        BfdCommand::Register {
            peer,
            scope_id,
            table,
            consumer,
            notify,
            auth,
            path,
        } => {
            let to = Target::new(peer, scope_id, net.table(table));
            // A per-session key wins over the global `[bfd]` default.
            let auth = auth.or_else(|| cfg.auth.clone());
            let new = Subscriber { notify, path, auth };
            let known = find_subscription(sessions, to, consumer, path.local);
            let key = match known {
                // A session that is Up stays what it is, unless the configuration says no.
                Some(key) if keeps(&sessions[&key], key, &path) => key,
                _ => path.place(to, || net.connected(to)),
            };
            let moved = known.filter(|old| *old != key);
            let old = moved.and_then(|old| unsubscribe(sessions, old, consumer)?.ended);
            let replaced = subscribe(sessions, peers, cfg, key, consumer, new);
            if let Some(s) = sessions.get_mut(&key) {
                s.learned = peers.local.get(&to).copied();
            }
            old.or(replaced)
        }
        BfdCommand::Deregister {
            peer,
            scope_id,
            table,
            local,
            consumer,
        } => {
            let to = Target::new(peer, scope_id, net.table(table));
            let key = find_subscription(sessions, to, consumer, local)?;
            // Added again, the neighbour is worth another warning.
            let of_it = |hops| (to, hops, consumer);
            peers.warned.remove(&of_it(Hops::Single));
            peers.warned.remove(&of_it(Hops::Multi));
            unsubscribe(sessions, key, consumer)?.ended
        }
        BfdCommand::LocalAddress { peer, table, local } => {
            let to = Target::new(peer, 0, net.table(table));
            peers.local.insert(to, local);
            for (_, s) in sessions.iter_mut().filter(|(key, _)| key.to == to) {
                s.learned = Some(local);
            }
            None
        }
    }
}

/// Whether the session `s`, keyed `key`, may go on with these options without being placed
/// again.
fn keeps(s: &PeerSession, key: SessionKey, path: &PathOptions) -> bool {
    match path.reach {
        Reach::Fixed(hops) => hops == key.hops,
        Reach::Auto => s.sess.state() == State::Up,
    }
}

/// The session `consumer` has subscribed to for `to` with the local address `local`.
fn find_subscription(
    sessions: &HashMap<SessionKey, PeerSession>,
    to: Target,
    consumer: BfdConsumer,
    local: Option<IpAddr>,
) -> Option<SessionKey> {
    let of_it = |(key, s): &(&SessionKey, &PeerSession)| {
        let subscriber = s.subscribers.get(&consumer);
        key.to == to && subscriber.is_some_and(|x| x.path.local == local)
    };
    sessions.iter().find(of_it).map(|(key, _)| *key)
}

/// Subscribe `consumer` to the session keyed `key`, creating that if it is new. Returns the
/// session this one takes the place of: both ends have to start over with another key.
fn subscribe(
    sessions: &mut HashMap<SessionKey, PeerSession>,
    peers: &mut Peers,
    cfg: &BfdConfig,
    key: SessionKey,
    consumer: BfdConsumer,
    new: Subscriber,
) -> Option<(SessionKey, PeerSession)> {
    let peer = key.to.peer;
    warn_of_weakness(&mut peers.warned, key, consumer, &new);
    let mut subscribers = HashMap::new();
    let mut pending_down = HashSet::new();
    if let Some(s) = sessions.get_mut(&key) {
        let before = s.subscribers.get(&consumer).map(|old| &old.auth);
        if s.creator != consumer || before.is_none_or(|auth| *auth == new.auth) {
            debug!(%peer, ?consumer, "BFD subscription added to existing session");
            s.subscribers.insert(consumer, new);
            return None;
        }
        info!(%peer, "BFD authentication changed; starting the session over");
        subscribers = mem::take(&mut s.subscribers);
        pending_down = mem::take(&mut s.pending_down);
    }
    info!(%peer, table = key.to.table, hops = ?key.hops, ?consumer, auth = new.auth.is_some(), "BFD session started");
    let timing = match key.hops {
        Hops::Single => cfg.session,
        Hops::Multi => cfg.multihop,
    };
    let session = PeerSession {
        peer,
        sess: Session::new(new_discriminator(sessions), timing),
        auth: new.auth.as_ref().map(|a| auth_state(a, timing.detect_mult)),
        auth_seq_until: None,
        local: None,
        learned: None,
        tx: None,
        tx_port: 0,
        tx_opened: None,
        tx_failures: 0,
        next_tx: Instant::now(), // begin the handshake immediately
        last_tx: None,
        detect_deadline: None,
        creator: consumer,
        subscribers,
        pending_down,
        echo: None,
    };
    let replaced = sessions.insert(key, session);
    if let Some(s) = sessions.get_mut(&key) {
        s.subscribers.insert(consumer, new);
    }
    replaced.map(|s| (key, s))
}

/// Warn, once per neighbour, of a session that is less protected than it may seem.
fn warn_of_weakness(
    warned: &mut HashSet<(Target, Hops, BfdConsumer)>,
    key: SessionKey,
    consumer: BfdConsumer,
    new: &Subscriber,
) {
    let (peer, min_ttl) = (key.to.peer, new.path.min_ttl);
    let is_weak = match key.hops {
        Hops::Multi => new.auth.is_none(),
        Hops::Single => new.path.limited,
    };
    let topic = (key.to, key.hops, consumer);
    if !is_weak {
        warned.remove(&topic);
    } else if warned.insert(topic) {
        match key.hops {
            Hops::Multi => {
                warn!(%peer, min_ttl, "multihop BFD without authentication: whoever can send with the peer's address can take the session down; set bfd-auth-type and bfd-auth-key, as bfd-min-ttl only keeps out senders that are too far away")
            }
            Hops::Single => {
                warn!(%peer, min_ttl, "bfd-min-ttl is not used: the BFD session is single-hop, which always requires 255")
            }
        }
    }
}

/// A subscription that was ended.
struct Unsubscribed {
    subscriber: Subscriber,
    /// Whether it is still owed a Down.
    owed: bool,
    /// The session, if that was the last one to it.
    ended: Option<(SessionKey, PeerSession)>,
}

/// End `consumer`'s subscription to the session keyed `key`, and the session with the last
/// one.
fn unsubscribe(
    sessions: &mut HashMap<SessionKey, PeerSession>,
    key: SessionKey,
    consumer: BfdConsumer,
) -> Option<Unsubscribed> {
    let s = sessions.get_mut(&key)?;
    let subscriber = s.subscribers.remove(&consumer)?;
    let owed = s.pending_down.remove(&consumer);
    let ended = if s.subscribers.is_empty() {
        info!(peer = %key.to.peer, hops = ?key.hops, "BFD session torn down (no subscribers)");
        sessions.remove_entry(&key)
    } else {
        None
    };
    Some(Unsubscribed {
        subscriber,
        owed,
        ended,
    })
}

/// Decide again which kind of session the peers get where that was left open: the address
/// that connects one may have come only now, or be gone. A session that is Up is left alone,
/// so no change of routes or addresses turns it into another one, and the others are looked
/// at when they are about to send. Returns whether there was a change.
fn place_again(
    sessions: &mut HashMap<SessionKey, PeerSession>,
    peers: &mut Peers,
    cfg: &BfdConfig,
    net: &mut impl Network,
) -> bool {
    let now = Instant::now();
    let mut moves = Vec::new();
    for (key, s) in sessions.iter() {
        if s.sess.state() == State::Up || now < s.next_tx {
            continue;
        }
        for (consumer, x) in &s.subscribers {
            let place = x.path.place(key.to, || net.connected(key.to));
            if place != *key {
                moves.push((*key, *consumer, place));
            }
        }
    }
    let has_moves = !moves.is_empty();
    for (from, consumer, key) in moves {
        let learned = sessions.get(&from).and_then(|s| s.learned);
        // A session that is not Up ends without a word, see `leave`.
        let Some(Unsubscribed {
            subscriber, owed, ..
        }) = unsubscribe(sessions, from, consumer)
        else {
            continue;
        };
        subscribe(sessions, peers, cfg, key, consumer, subscriber);
        if let Some(s) = sessions.get_mut(&key) {
            s.learned = learned;
            if owed {
                s.pending_down.insert(consumer);
            }
        }
    }
    has_moves
}

/// End a session that was removed or replaced while its protocol goes on: tell the
/// peer (RFC 5880 §6.8.16), which would find out by its detection time otherwise and take it
/// for a failure of the path. Only if the session was Up and the peer not overdue, so that a
/// failure is not taken back which the protocol has noticed first and the peer not yet. The
/// first packet goes out here, before a new session with the peer can start.
fn leave(mut s: PeerSession) -> Option<Leaving> {
    if s.sess.state() != State::Up || is_overdue(&s) {
        return None;
    }
    // Before it is disabled, as that slows it down.
    let interval = Duration::from_micros(s.sess.transmit_interval_us());
    s.sess.disable();
    send(&mut s);
    s.next_tx = Instant::now() + interval;
    Some(Leaving {
        // As many as the peer has to miss to take us for gone.
        left: GOODBYES.max(s.sess.detect_mult()) - 1,
        s,
        interval,
    })
}

/// Whether nothing came from the peer for two of its intervals.
fn is_overdue(s: &PeerSession) -> bool {
    let detection_time = Duration::from_micros(s.sess.detection_time_us());
    let allowed = 2 * Duration::from_micros(s.sess.receive_interval_us());
    s.detect_deadline
        .is_none_or(|end| Instant::now() + detection_time > end + allowed)
}

/// Send the packets that are due to the peers of removed sessions, and forget those that got
/// all of them. If a session with such a peer has started meanwhile, that one does the talking.
fn say_goodbye(
    leaving: &mut HashMap<SessionKey, Leaving>,
    sessions: &HashMap<SessionKey, PeerSession>,
) {
    let now = Instant::now();
    leaving.retain(|key, l| {
        if sessions.contains_key(key) {
            return false;
        }
        if now >= l.s.next_tx {
            send(&mut l.s);
            l.s.next_tx = now + l.interval;
            l.left -= 1;
        }
        l.left > 0
    });
}

/// The authentication state of a new session. Its sequence numbers start at a random one, or
/// packets recorded before a restart would fit again after it.
fn auth_state(auth: &AuthConfig, detect_mult: u8) -> AuthState {
    auth.new_state(detect_mult).starting_at(random_u32())
}

/// The socket for the address family of `peer`, if there is one.
fn family<'a, T>(peer: IpAddr, v4: &'a Option<T>, v6: &'a Option<T>) -> Option<&'a T> {
    match peer {
        IpAddr::V4(_) => v4.as_ref(),
        IpAddr::V6(_) => v6.as_ref(),
    }
}

/// Set up Echo (RFC 5880 §6.4) for a peer with a resolvable egress interface; the
/// neighbour's MAC is resolved lazily once Echo starts.
fn echo_state(params: EchoParams, to: Target, net: &mut Net) -> Option<EchoState> {
    let in_vrf = |ifindex| net.in_vrf(to, ifindex);
    let (ifindex, ifname, our_ip) = match to.peer {
        IpAddr::V4(v4) => {
            let e = bfd_echo::egress_for(v4, in_vrf)?;
            (e.ifindex, e.ifname, IpAddr::V4(e.our_ip))
        }
        IpAddr::V6(v6) => {
            let e = bfd_echo::egress_for_v6(v6, to.scope, in_vrf)?;
            (e.ifindex, e.ifname, IpAddr::V6(e.our_ip))
        }
    };
    Some(EchoState {
        ifindex,
        ifname,
        our_ip,
        dst_mac: None,
        seq: RandomState::new().build_hasher().finish(),
        next_tx: Instant::now(),
        last_rx: None,
        params,
    })
}

/// Drop the subscriptions of protocol engine generations that have ended — each
/// generation registers its peers with a down channel of its own, which closes when the
/// generation's task ends — and tear down every session nobody subscribes to any more.
/// A configuration reload replaces an engine generation without deregistering its peers
/// one by one; the replacement re-registers the peers it still has (replacing the old
/// subscription), and this retires the rest, so a replaced generation's sessions neither
/// run on forever nor swallow a Down the running generation needs.
fn retire_gone_subscribers(sessions: &mut HashMap<SessionKey, PeerSession>) {
    sessions.retain(|_, s| {
        s.subscribers.retain(|_, x| !x.notify.is_closed());
        let subscribers = &s.subscribers;
        s.pending_down
            .retain(|consumer| subscribers.contains_key(consumer));
        if s.subscribers.is_empty() {
            info!(peer = %s.peer, "BFD session torn down (its subscribers ended)");
        }
        !s.subscribers.is_empty()
    });
}

/// Starts the single BFD engine on first demand: at startup when a configured protocol
/// enables BFD, or later when a reload starts an engine generation that does. Until then
/// `show bfd` answers that BFD is not enabled; once started, the engine runs until the
/// daemon shuts down.
pub struct Launcher {
    /// The daemon-wide shutdown signal the engine observes.
    shutdown: tokio::sync::watch::Sender<bool>,
    state: std::sync::Mutex<LauncherState>,
}

struct LauncherState {
    /// The registration receiver and query route, until the engine is started.
    pending: Option<(
        mpsc::Receiver<BfdCommand>,
        crate::query::QueryRoute<BfdQuery>,
        usize,
    )>,
    /// The running engine's task.
    join: Option<tokio::task::JoinHandle<()>>,
    /// Keeps `show bfd` routed to the running engine.
    _route: Option<crate::reload::Parked>,
}

impl Launcher {
    /// A launcher for the engine reading `register`, answering `show bfd` through
    /// `queries` (on a query channel of `query_capacity`), and stopping on `shutdown`.
    pub fn new(
        register: mpsc::Receiver<BfdCommand>,
        queries: crate::query::QueryRoute<BfdQuery>,
        query_capacity: usize,
        shutdown: tokio::sync::watch::Sender<bool>,
    ) -> Self {
        Launcher {
            shutdown,
            state: std::sync::Mutex::new(LauncherState {
                pending: Some((register, queries, query_capacity)),
                join: None,
                _route: None,
            }),
        }
    }

    /// Start the engine with the configuration `config` builds, unless it is already
    /// running (it then keeps the configuration it was started with).
    pub fn ensure_running(&self, config: impl FnOnce() -> BfdConfig) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some((register, route, capacity)) = state.pending.take() else {
            return;
        };
        let (queries, endpoint) = crate::query::open(&route, capacity);
        let config = config();
        let shutdown = self.shutdown.subscribe();
        state.join = Some(tokio::spawn(async move {
            if let Err(e) = run(config, register, queries, shutdown).await {
                error!(error = %e, "BFD engine stopped");
            }
        }));
        state._route = Some(endpoint);
    }

    /// Whether the engine has been started.
    fn is_running(&self) -> bool {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.pending.is_none()
    }

    /// The running engine's task, for the graceful-shutdown wait.
    pub fn take_join(&self) -> Option<tokio::task::JoinHandle<()>> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.join.take()
    }
}

/// What connects the BGP engine to this one.
pub struct BgpLink {
    /// The peers whose session went down.
    pub down: mpsc::Receiver<Target>,
    pub register: mpsc::Sender<BfdCommand>,
    pub launcher: std::sync::Arc<Launcher>,
}

impl BgpLink {
    /// Tell the BFD engine which address of ours the BGP session to `peer` runs from, see
    /// [`BfdCommand::LocalAddress`]. Does not wait for it.
    pub fn local_address(&self, peer: IpAddr, table: u32, local: IpAddr) {
        // While the engine is not running nobody would take it out of the queue.
        if is_link_local(peer) || !self.launcher.is_running() {
            return;
        }
        let command = BfdCommand::LocalAddress { peer, table, local };
        if let Err(mpsc::error::TrySendError::Full(command)) = self.register.try_send(command) {
            let register = self.register.clone();
            tokio::spawn(async move { register.send(command).await.ok() });
        }
    }
}

/// Notify every subscriber that `peer`'s session has gone down. The runner must never
/// block on a consumer, so delivery is `try_send`; a subscriber whose queue is full is
/// remembered in `pending_down` and retried by [`service`] until it takes the Down.
fn notify_down(to: Target, s: &mut PeerSession) {
    s.pending_down.extend(s.subscribers.keys().copied());
    deliver_pending_down(to, s);
}

/// Hand every owed Down to its subscriber. One that is still full stays owed; one that
/// is gone (closed channel, or deregistered meanwhile) no longer needs telling.
fn deliver_pending_down(to: Target, s: &mut PeerSession) {
    let peer = to.peer;
    let subscribers = &s.subscribers;
    s.pending_down.retain(|consumer| {
        let Some(subscriber) = subscribers.get(consumer) else {
            return false;
        };
        match subscriber.notify.try_send(to) {
            Ok(()) => false,
            Err(mpsc::error::TrySendError::Full(_)) => {
                debug!(%peer, ?consumer, "BFD Down deferred: subscriber queue full");
                true
            }
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        }
    });
}

/// The checks on a packet for the session keyed `key` before anything in it is looked at:
/// where it came from, by its TTL and by the interface, which `may_arrive` judges. `min_ttl`
/// is the limit of a multihop session; a single-hop one takes 255 only (RFC
/// 5881 §5, §9). They apply to authenticated sessions as well, where the RFC leaves the
/// choice: every sender has to use 255, so the check costs no interoperability, and it
/// spares the digest of a packet from beyond the link.
fn admit(
    key: SessionKey,
    min_ttl: u8,
    rx: &Received,
    may_arrive: &mut dyn FnMut(SessionKey, u32) -> bool,
) -> Result<(), Discard> {
    match key.hops {
        Hops::Single if rx.ttl != Some(SENT_TTL) => return Err(Discard::Ttl),
        Hops::Multi if rx.ttl.is_none_or(|ttl| ttl < min_ttl) => return Err(Discard::LowTtl),
        _ => {}
    }
    match rx.ifindex {
        // A link-local peer's session is keyed by the receiving interface already.
        Some(_) if key.to.scope != 0 => Ok(()),
        Some(ifindex) if may_arrive(key, ifindex) => Ok(()),
        _ => Err(Discard::Interface),
    }
}

/// Handle a datagram as it came off a receive socket: find its session, apply the
/// [checks](admit), and hand what passes to [`on_receive`].
fn on_datagram(
    sessions: &mut HashMap<SessionKey, PeerSession>,
    discards: &mut Discards,
    buf: &[u8],
    arrival: (u32, Hops),
    rx: &Received,
    may_arrive: &mut dyn FnMut(SessionKey, u32) -> bool,
) {
    let Some(found) = session_of(sessions, arrival, rx) else {
        return;
    };
    let admitted = found.and_then(|key| {
        let min_ttl = sessions[&key].min_ttl();
        admit(key, min_ttl, rx, may_arrive).map(|()| key)
    });
    match admitted {
        Ok(key) => on_receive(sessions, buf, key),
        Err(why) => {
            discards.note(why, rx.src.ip(), rx);
        }
    }
}

/// Handle a received datagram: decode it, demultiplex it to the session
/// keyed `key`, fold it into the FSM, and (re)arm that session's detection
/// timer. A transition out of Up to Down notifies the subscribers, unless the neighbour
/// is administratively down: that says nothing about the path, and every subscriber has
/// a liveness mechanism of its own (RFC 5882 §3.2, §4.2).
fn on_receive(sessions: &mut HashMap<SessionKey, PeerSession>, buf: &[u8], key: SessionKey) {
    let Some(pkt) = ControlPacket::decode(buf) else {
        return;
    };
    forget_sequence(sessions, key, Instant::now());
    let Some(s) = sessions.get_mut(&key) else {
        return;
    };
    if !s.sess.accepts(&pkt) {
        debug!(peer = %s.peer, your_discr = pkt.your_discr, "BFD packet for another session; discarded");
        return;
    }
    // Authentication policy (RFC 5880 §6.8.6): a session configured for auth requires
    // a present, valid Authentication Section; an unauthenticated session rejects any
    // packet that carries one.
    match &mut s.auth {
        Some(st) => {
            if !pkt.auth_present || !st.verify(buf) {
                debug!(peer = %s.peer, "BFD packet failed authentication; discarded");
                return;
            }
        }
        None => {
            if pkt.auth_present {
                return;
            }
        }
    }
    let old_interval = s.sess.transmit_interval_us();
    let transition = s.sess.on_packet(&pkt);
    if let Some(t) = transition {
        info!(peer = %s.peer, from = t.from.label(), to = t.to.label(), "BFD session state change");
        if t.from == State::Up && t.to == State::Down && pkt.state != State::AdminDown {
            notify_down(key.to, s);
        }
    }
    let interval = s.sess.transmit_interval_us();
    if transition.is_some() || s.sess.owes_final() {
        // A state change must be advertised to the neighbour as soon as practical, and
        // a Poll answered without waiting for the transmit timer (RFC 5880 §6.8.7).
        s.next_tx = Instant::now();
    } else if interval != old_interval {
        // The neighbour changed its Required Min RX Interval: the new interval applies
        // from the previous packet on, not from the next one (§6.8.3).
        if let Some(last) = s.last_tx {
            s.next_tx = last + Duration::from_micros(interval);
        }
    }
    // We have heard the neighbour: (re)arm the detection timer from the freshly
    // negotiated receive interval.
    let detection_time = Duration::from_micros(s.sess.detection_time_us());
    let now = Instant::now();
    s.detect_deadline = Some(now + detection_time);
    s.auth_seq_until = Some(now + 2 * detection_time);
}

/// Fire any elapsed detection timeout, then send any due Control packet, for every
/// session. A detection timeout on a session that had been up notifies subscribers;
/// a Down a subscriber could not take earlier is retried first. `open` opens the sockets for
/// a session, with the source it had before, if any.
fn service(
    sessions: &mut HashMap<SessionKey, PeerSession>,
    open: &mut dyn FnMut(SessionKey, Source) -> Result<Opened>,
) {
    let now = Instant::now();
    for (key, s) in sessions.iter_mut() {
        if !s.pending_down.is_empty() {
            deliver_pending_down(key.to, s);
        }
        if let Some(d) = s.detect_deadline {
            if now >= d {
                s.detect_deadline = None; // disarm until the neighbour is heard again
                if let Some(t) = s.sess.on_detect_timeout() {
                    warn!(peer = %s.peer, "BFD detection time expired; session down");
                    s.next_tx = now; // announce the Down state immediately
                    if t.from == State::Up {
                        notify_down(key.to, s);
                    }
                }
            }
        }
        if now >= s.next_tx {
            transmit(*key, s, open);
            let interval = Duration::from_micros(s.sess.transmit_interval_us());
            s.last_tx = Some(now);
            s.next_tx = now + interval.max(reopen_pause(key.hops, s.tx_failures));
        }
    }
}

/// How long to wait before a socket that could not be opened `failures` times in a row is
/// tried again. A neighbour on the link gets no more than the usual interval, which is about a
/// second: what is missing there comes with the link.
fn reopen_pause(hops: Hops, failures: u32) -> Duration {
    match (hops, failures) {
        (Hops::Single, _) | (_, 0) => Duration::ZERO,
        (Hops::Multi, n) => MAX_REOPEN_PAUSE.min(Duration::from_secs(1 << (n - 1).min(8))),
    }
}

/// Send a Control packet, opening the transmit socket first if there is none. Until the
/// session is Up that is done again every [`REOPEN_AFTER`]: the socket keeps the source address the
/// routes gave it when it was opened, and it may be one the peer does not know us by. A
/// session that is Up keeps the address when it needs a new socket, as the peer goes by it.
fn transmit(
    key: SessionKey,
    s: &mut PeerSession,
    open: &mut dyn FnMut(SessionKey, Source) -> Result<Opened>,
) {
    let peer = s.peer;
    let up = s.sess.state() == State::Up;
    if !up {
        let now = Instant::now();
        let recent = |t| now.duration_since(t) < REOPEN_AFTER;
        if !s.tx_opened.is_some_and(recent) {
            s.tx = None;
            s.tx_opened = Some(now);
        } else if s.tx.is_none() {
            return;
        }
    }
    if s.tx.is_none() {
        let addr = match key.hops {
            _ if up => s.local,
            Hops::Single => None,
            Hops::Multi => key.local.or(s.learned),
        };
        let port = s.tx_port;
        match open(key, Source { addr, port }) {
            Ok(opened) => {
                let from = opened.tx.local_addr().ok();
                s.tx_port = from.map_or(0, |a| a.port());
                s.local = from.map(|a| a.ip());
                s.tx = Some(opened.tx);
                // Not while Up, where it would forget the Echoes that are outstanding.
                if !up || s.echo.is_none() {
                    s.echo = opened.echo;
                }
                if mem::take(&mut s.tx_failures) > 0 {
                    info!(%peer, "BFD can send to the peer now");
                }
            }
            Err(e) => {
                s.tx_failures += 1;
                if s.tx_failures == 1 {
                    warn!(%peer, error = %format!("{e:#}"), "BFD cannot send to the peer yet; trying again");
                }
                return;
            }
        }
    }
    send(s);
}

/// Send a Control packet on the transmit socket, if there is one.
fn send(s: &mut PeerSession) {
    let Some(tx) = &s.tx else { return };
    let mand = s.sess.build_control().encode();
    // Append the Authentication Section (and set the A bit) when configured; otherwise the
    // bare 24-octet mandatory packet goes on the wire.
    let sent = match &mut s.auth {
        Some(st) => tx.send(&st.append(&mand)),
        None => tx.send(&mand),
    };
    if let Err(e) = sent {
        debug!(peer = %s.peer, error = %e, "BFD packet not sent");
        if !is_passing(&e) {
            s.tx = None;
        }
    }
}

/// Whether a send error says nothing about the socket: no room for the packet, one refused
/// by a filter, or the peer's answer that nobody listens there.
fn is_passing(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        ErrorKind::WouldBlock | ErrorKind::ConnectionRefused | ErrorKind::PermissionDenied
    ) || e.raw_os_error() == Some(libc::ENOBUFS)
}

/// The earliest deadline across all sessions (transmit or detection), or `None`
/// when there are no sessions (the runner then idles until a registration).
fn next_wakeup(sessions: &HashMap<SessionKey, PeerSession>) -> Option<Instant> {
    let mut wake: Option<Instant> = None;
    for s in sessions.values() {
        wake = Some(wake.map_or(s.next_tx, |w: Instant| w.min(s.next_tx)));
        // An owed Down is retried soon, not at the next (possibly slow) transmit.
        if !s.pending_down.is_empty() {
            let r = Instant::now() + DOWN_RETRY;
            wake = Some(wake.map_or(r, |w: Instant| w.min(r)));
        }
        if let Some(d) = s.detect_deadline {
            wake = Some(wake.map_or(d, |w: Instant| w.min(d)));
        }
        // Echo transmit and detection deadlines, while the session is Up.
        if let Some(echo) = &s.echo {
            if s.sess.state() == State::Up {
                wake = Some(wake.map_or(echo.next_tx, |w: Instant| w.min(echo.next_tx)));
                if let Some(last) = echo.last_rx {
                    let d = last + Duration::from_micros(echo.detect_us());
                    wake = Some(wake.map_or(d, |w: Instant| w.min(d)));
                }
            }
        }
    }
    wake
}

/// Snapshot the sessions for the renderer (so rendering touches no live state),
/// sorted by peer for a stable listing.
fn snapshot(sessions: &HashMap<SessionKey, PeerSession>) -> Vec<SessionInfo> {
    let mut out: Vec<SessionInfo> = sessions
        .iter()
        .map(|(key, s)| SessionInfo {
            peer: s.peer,
            state: s.sess.state(),
            local_discr: s.sess.local_discr(),
            remote_discr: s.sess.remote_discr(),
            tx_ms: s.sess.transmit_interval_us() / 1000,
            detect_ms: s.sess.detection_time_us() / 1000,
            diag: s.sess.local_diag(),
            echo: s.echo.is_some(),
            table: (key.to.scope == 0).then_some(key.to.table),
            hops: key.hops,
            auth: s.auth.is_some(),
            min_ttl: match key.hops {
                Hops::Single => SENT_TTL,
                Hops::Multi => s.min_ttl(),
            },
            local: s.local,
        })
        .collect();
    out.sort_by_key(|a| (a.peer, a.table, a.local, a.local_discr));
    out
}

/// Render the BFD sessions, one per line — `show bfd`.
fn render_bfd_sessions(rows: &[SessionInfo]) -> String {
    if rows.is_empty() {
        return "no bfd sessions\n".to_string();
    }
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{:<28} {:<10} {:>11} {:>12} {:>8} {:>8} {:<22} {:<5} {:<5} {:<6} {:<4} {:>7} local",
        "peer",
        "state",
        "local-discr",
        "remote-discr",
        "tx",
        "detect",
        "diag",
        "echo",
        "table",
        "hops",
        "auth",
        "min-ttl"
    );
    for r in rows {
        let _ = writeln!(
            out,
            "{:<28} {:<10} {:>11} {:>12} {:>6}ms {:>6}ms {:<22} {:<5} {:<5} {:<6} {:<4} {:>7} {}",
            r.peer.to_string(),
            r.state.label(),
            r.local_discr,
            r.remote_discr,
            r.tx_ms,
            r.detect_ms,
            diag_label(r.diag),
            if r.echo { "yes" } else { "no" },
            table_label(r.table),
            hops_label(r.hops),
            if r.auth { "yes" } else { "no" },
            r.min_ttl,
            r.local.map_or("-".to_string(), |l| l.to_string()),
        );
    }
    out
}

fn table_label(table: Option<u32>) -> String {
    match table {
        None => "-".to_string(),
        Some(RT_TABLE_MAIN) => "main".to_string(),
        Some(table) => table.to_string(),
    }
}

fn hops_label(hops: Hops) -> &'static str {
    match hops {
        Hops::Single => "single",
        Hops::Multi => "multi",
    }
}

/// The lines `show bfd` ends with once packets were discarded; empty until then.
fn render_discards(d: &Discards) -> String {
    let mut out = String::new();
    if d.ttl != 0 || d.interface != 0 {
        let _ = writeln!(
            out,
            "discarded packets: {} with a TTL other than 255, {} on another interface",
            d.ttl, d.interface
        );
    }
    if d.low_ttl != 0 || d.address != 0 {
        let _ = writeln!(
            out,
            "discarded multihop packets: {} below the minimum TTL, {} to another local address",
            d.low_ttl, d.address
        );
    }
    out
}

/// The sessions and discarded packets as Prometheus metrics, for `show metrics`.
fn render_metrics(rows: &[SessionInfo], d: &Discards) -> String {
    let mut out = String::new();
    let name = "wren_bfd_session_up";
    metrics::family(
        &mut out,
        name,
        "Whether a BFD session is Up (1) or not (0).",
        "gauge",
    );
    for r in rows {
        let (peer, table) = (r.peer.to_string(), table_label(r.table));
        let local = r.local.map_or(String::new(), |l| l.to_string());
        let labels = [
            ("peer", peer.as_str()),
            ("local", local.as_str()),
            ("table", table.as_str()),
            ("hops", hops_label(r.hops)),
        ];
        metrics::sample(&mut out, name, &labels, u8::from(r.state == State::Up));
    }
    let name = "wren_bfd_discarded_packets_total";
    metrics::family(
        &mut out,
        name,
        "BFD packets discarded before they reached a session, by reason.",
        "counter",
    );
    for (reason, count) in [
        ("ttl", d.ttl),
        ("interface", d.interface),
        ("min-ttl", d.low_ttl),
        ("local-address", d.address),
    ] {
        metrics::sample(&mut out, name, &[("reason", reason)], count);
    }
    out
}

/// A short label for a BFD diagnostic code (RFC 5880 §4.1) for `show bfd`.
fn diag_label(d: Diag) -> &'static str {
    match d {
        Diag::None => "none",
        Diag::ControlDetectionTimeExpired => "control-detect-expired",
        Diag::EchoFunctionFailed => "echo-failed",
        Diag::NeighborSignaledDown => "neighbor-down",
        Diag::AdministrativelyDown => "admin-down",
        Diag::Other(_) => "other",
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddrV6};
    use std::os::fd::AsRawFd;

    use anyhow::bail;

    use super::*;

    #[test]
    fn renders_an_empty_and_a_populated_table() {
        assert_eq!(render_bfd_sessions(&[]), "no bfd sessions\n");
        let rows = vec![SessionInfo {
            peer: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            state: State::Up,
            local_discr: 1,
            remote_discr: 2,
            tx_ms: 270,
            detect_ms: 900,
            diag: Diag::EchoFunctionFailed,
            echo: true,
            table: Some(100),
            hops: Hops::Multi,
            auth: false,
            min_ttl: 1,
            local: Some("10.0.9.1".parse().unwrap()),
        }];
        let out = render_bfd_sessions(&rows);
        assert!(out.contains("10.0.0.2"));
        assert!(out.contains("Up"));
        assert!(out.contains("900ms"));
        assert!(out.contains("echo-failed"));
        assert!(
            out.contains(" yes   100   multi  no         1 10.0.9.1\n"),
            "{out}"
        );
    }

    #[test]
    fn renders_an_ipv6_link_local_peer() {
        let rows = vec![SessionInfo {
            peer: "fe80::1".parse().unwrap(),
            state: State::Up,
            local_discr: 3,
            remote_discr: 4,
            tx_ms: 180,
            detect_ms: 600,
            diag: Diag::None,
            echo: false,
            table: None,
            hops: Hops::Single,
            auth: false,
            min_ttl: 1,
            local: None,
        }];
        let out = render_bfd_sessions(&rows);
        assert!(out.contains("fe80::1"));
        assert!(out.contains("600ms"));
    }

    #[tokio::test]
    async fn a_single_hop_session_is_found_by_family_vrf_and_interface() {
        let find = |key: SessionKey, src: SocketAddr, table| {
            let rx = Received {
                src,
                ..arrival("10.0.0.2:49152", Some(255), Some(7))
            };
            async move {
                let (notify, _rx) = mpsc::channel(1);
                let sessions = HashMap::from([(key, session_for(key.to.peer, 1, notify).await)]);
                session_of(&sessions, (table, Hops::Single), &rx) == Some(Ok(key))
            }
        };
        let key = |peer: &str, scope, table| {
            SessionKey::single_hop(Target::new(peer.parse().unwrap(), scope, table))
        };
        let v6 = |ip: &str, scope| SocketAddrV6::new(ip.parse().unwrap(), 49152, 0, scope).into();
        let v4: SocketAddr = "10.0.0.2:49152".parse().unwrap();
        assert!(find(key("10.0.0.2", 0, 254), v4, 254).await);
        assert!(!find(key("10.0.0.2", 0, 254), v4, 100).await);
        assert!(find(key("2001:db8::1", 0, 100), v6("2001:db8::1", 7), 100).await);
        // A link-local source is found by the receiving interface alone, however the protocol
        // registered it. The scope the kernel reports is another one, that of the VRF
        // device, on a port of a VRF.
        for table in [100, RT_TABLE_MAIN] {
            assert!(find(key("fe80::1", 7, table), v6("fe80::1", 10), 100).await);
            assert!(!find(key("fe80::1", 8, table), v6("fe80::1", 8), 100).await);
        }
    }

    /// The key of a session to `peer` in the default VRF.
    fn at(peer: IpAddr) -> SessionKey {
        SessionKey::single_hop(Target::new(peer, 0, RT_TABLE_MAIN))
    }

    /// One pass of the runner, for sessions whose packets nobody looks at.
    fn pass(sessions: &mut HashMap<SessionKey, PeerSession>) {
        let nobody = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        service(sessions, &mut |_, _| connected(&nobody));
    }

    /// A transmit socket to `peer`.
    fn connected(peer: &UdpSocket) -> Result<Opened> {
        let tx = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        tx.connect(peer.local_addr()?)?;
        Ok(Opened { tx, echo: None })
    }

    /// A socket that receives what a session sends.
    fn receiver() -> UdpSocket {
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        sock.set_nonblocking(true).unwrap();
        sock
    }

    /// The engine used to give a session up for good if there was no route to the
    /// peer when it was registered, as at boot.
    #[tokio::test(start_paused = true)]
    async fn a_session_starts_once_its_peer_can_be_reached() {
        let peer = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let (notify, _rx) = mpsc::channel(1);
        let mut session = session_for(peer, 1, notify).await;
        session.next_tx = Instant::now();
        let mut sessions = HashMap::from([(at(peer), session)]);
        let far = receiver();
        for _ in 0..3 {
            service(&mut sessions, &mut |_, _| bail!("no route"));
            assert!(sessions[&at(peer)].tx_failures > 0);
            let wake = next_wakeup(&sessions).unwrap();
            assert!(wake > Instant::now(), "no busy loop");
            tokio::time::advance(wake - Instant::now()).await;
        }
        service(&mut sessions, &mut |_, _| connected(&far));
        assert_eq!(sessions[&at(peer)].tx_failures, 0);
        assert!(far.recv(&mut [0; 64]).is_ok(), "sent at once");
    }

    /// The socket is opened again until the session is Up, even if the peer is heard: it may
    /// have been opened when the routes led elsewhere, with a source address the peer does
    /// not know us by. The port stays the same.
    #[tokio::test(start_paused = true)]
    async fn the_socket_is_opened_again_until_the_session_is_up() {
        let peer = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let key = at(peer);
        let (notify, _rx) = mpsc::channel(1);
        let mut sessions = HashMap::from([(key, session_for(peer, 1, notify).await)]);
        let far = receiver();
        let mut ports = Vec::new();
        let heard = [None, Some(State::Down), Some(State::Down), Some(State::Up)];
        for state in heard.into_iter().chain([Some(State::Up); 2]) {
            tokio::time::advance(REOPEN_AFTER).await;
            if let Some(state) = state {
                let discr = u32::from(state == State::Up);
                on_receive(&mut sessions, &peer_packet(state, false, discr, 300), key);
            }
            sessions.get_mut(&key).unwrap().next_tx = Instant::now();
            service(&mut sessions, &mut |_, from| {
                ports.push(from.port);
                connected(&far)
            });
        }
        assert_eq!(sessions[&key].sess.state(), State::Up);
        // Three times before it was Up; the last of these sockets is kept.
        assert_eq!((ports.len(), ports[0]), (3, 0), "asked for: {ports:?}");
        assert!(
            ports[1..].iter().all(|p| *p != 0),
            "the port in use is asked for"
        );
    }

    /// A peer can ask for an answer at any rate, and each is sent at once.
    #[tokio::test(start_paused = true)]
    async fn a_peer_that_polls_does_not_have_the_socket_opened_for_each_answer() {
        let peer = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let key = at(peer);
        #[derive(Clone, Copy, PartialEq, Debug)]
        enum Path {
            Works,
            NoSocket,
            SendFails,
        }
        for path in [Path::Works, Path::NoSocket, Path::SendFails] {
            let (notify, _rx) = mpsc::channel(1);
            let mut sessions = HashMap::from([(key, session_for(peer, 1, notify).await)]);
            let far = receiver();
            let mut opened = 0;
            for _ in 0..200 {
                on_receive(&mut sessions, &peer_packet(State::Down, true, 0, 300), key);
                service(&mut sessions, &mut |_, _| {
                    opened += 1;
                    if path == Path::NoSocket {
                        bail!("no route");
                    }
                    let opened = connected(&far)?;
                    if path == Path::SendFails {
                        // SAFETY: the descriptor is open.
                        unsafe { libc::shutdown(opened.tx.as_raw_fd(), libc::SHUT_WR) };
                    }
                    Ok(opened)
                });
                tokio::time::advance(Duration::from_millis(10)).await;
            }
            assert_eq!(opened, 3, "in two seconds, {path:?}");
            let answers = std::iter::from_fn(|| far.recv(&mut [0; 64]).ok()).count();
            assert_eq!(answers, if path == Path::Works { 200 } else { 0 });
        }
    }

    #[test]
    fn only_errors_about_the_socket_or_the_route_open_it_again() {
        let passing = |errno| is_passing(&io::Error::from_raw_os_error(errno));
        for errno in [libc::EAGAIN, libc::ECONNREFUSED, libc::EPERM, libc::ENOBUFS] {
            assert!(passing(errno), "{errno}");
        }
        for errno in [
            libc::ENETUNREACH,
            libc::EHOSTUNREACH,
            libc::ENODEV,
            libc::EINVAL,
        ] {
            assert!(!passing(errno), "{errno}");
        }
    }

    /// A fresh session for `peer` with a single BGP subscriber reporting to `notify`.
    async fn session_for(peer: IpAddr, discr: u32, notify: mpsc::Sender<Target>) -> PeerSession {
        let cfg = SessionConfig {
            desired_min_tx_us: 300_000,
            required_min_rx_us: 300_000,
            detect_mult: 3,
        };
        let mut subscribers = HashMap::new();
        let subscriber = Subscriber {
            notify,
            path: PathOptions::SINGLE_HOP,
            auth: None,
        };
        subscribers.insert(BfdConsumer::Bgp, subscriber);
        PeerSession {
            peer,
            sess: Session::new(discr, cfg),
            auth: None,
            auth_seq_until: None,
            local: None,
            learned: None,
            tx: None,
            tx_port: 0,
            tx_opened: None,
            tx_failures: 0,
            next_tx: Instant::now() + Duration::from_secs(3600),
            last_tx: None,
            detect_deadline: None,
            creator: BfdConsumer::Bgp,
            subscribers,
            pending_down: HashSet::new(),
            echo: None,
        }
    }

    /// Bring the session keyed `key` Up: the neighbour reports Init, which takes a
    /// Down session straight to Up (RFC 5880 §6.8.6).
    fn bring_up(sessions: &mut HashMap<SessionKey, PeerSession>, key: SessionKey) {
        let local = sessions[&key].sess.local_discr();
        let pkt = ControlPacket {
            diag: Diag::None,
            state: State::Init,
            poll: false,
            final_: false,
            cpi: false,
            demand: false,
            detect_mult: 3,
            my_discr: 0x1000 + local,
            your_discr: local,
            desired_min_tx: 300_000,
            required_min_rx: 300_000,
            required_min_echo_rx: 0,
            auth_present: false,
        };
        on_receive(sessions, &pkt.encode(), key);
        assert_eq!(sessions[&key].sess.state(), State::Up);
    }

    /// Let the session keyed `key` miss its detection time, so the next service pass
    /// takes it Up → Down.
    fn expire(sessions: &mut HashMap<SessionKey, PeerSession>, key: SessionKey) {
        sessions.get_mut(&key).unwrap().detect_deadline = Some(Instant::now());
    }

    /// Issue #35: a reload replaces an IGP engine generation. Each generation registers
    /// its peers with a down channel of its own (`bfd_generation` in `main`), so a Down
    /// reaches the generation running now; the subscriptions of a generation that has
    /// ended are retired, including peers its successor never re-registers, so repeated
    /// reloads leave no stale subscriber or session behind.
    #[tokio::test]
    async fn a_down_reaches_the_generation_that_replaced_the_subscriber() {
        let kept = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
        let dropped = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 3));
        let cfg = config();
        let mut sessions = HashMap::new();
        // One engine generation: registers `peers` with its own down channel.
        async fn generation(
            sessions: &mut HashMap<SessionKey, PeerSession>,
            cfg: &BfdConfig,
            peers: &[IpAddr],
        ) -> mpsc::Receiver<Target> {
            let (notify, down) = mpsc::channel(4);
            for &peer in peers {
                let register = BfdCommand::Register {
                    peer,
                    scope_id: 0,
                    table: RT_TABLE_MAIN,
                    consumer: BfdConsumer::Ospf,
                    notify: notify.clone(),
                    auth: None,
                    path: PathOptions::SINGLE_HOP,
                };
                handle_command(
                    sessions,
                    &mut Peers::default(),
                    cfg,
                    &mut Net1(None),
                    register,
                );
            }
            down
        }
        let startup = generation(&mut sessions, &cfg, &[kept, dropped]).await;
        // Reloads: each replaces the running generation, which then ends.
        let mut running = startup;
        for _ in 0..3 {
            let next = generation(&mut sessions, &cfg, &[kept]).await;
            drop(running);
            running = next;
            retire_gone_subscribers(&mut sessions);
            let tracked: Vec<_> = sessions.keys().copied().collect();
            assert_eq!(tracked, [at(kept)], "only the running generation's peer");
            assert_eq!(sessions[&at(kept)].subscribers.len(), 1);
        }
        let key = at(kept);
        bring_up(&mut sessions, key);
        expire(&mut sessions, key);
        pass(&mut sessions);
        let down = running.try_recv().ok();
        assert_eq!(
            down,
            Some(key.to),
            "the Down reaches the running generation"
        );
        // The protocol is disabled by a reload: its last generation ends.
        drop(running);
        retire_gone_subscribers(&mut sessions);
        assert!(sessions.is_empty());
    }

    #[tokio::test]
    async fn a_full_subscriber_queue_still_receives_down() {
        // Issue #30: the subscriber's queue is full at the moment the session fails.
        // The Down must not be dropped — once the subscriber drains, it observes it
        // without needing another transition.
        let peer = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let filler = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 99));
        let (notify, mut rx) = mpsc::channel(1);
        notify.try_send(at(filler).to).unwrap(); // the subscriber is behind: its queue is full
        let key = at(peer);
        let mut sessions = HashMap::new();
        sessions.insert(key, session_for(peer, 1, notify).await);
        bring_up(&mut sessions, key);

        expire(&mut sessions, key);
        pass(&mut sessions);
        assert_eq!(sessions[&key].sess.state(), State::Down);

        // The subscriber catches up; the runner's next pass hands it the Down.
        assert_eq!(rx.try_recv().ok(), Some(at(filler).to));
        pass(&mut sessions);
        assert_eq!(rx.try_recv().ok(), Some(at(peer).to));
    }

    #[tokio::test]
    async fn an_owed_down_is_delivered_once_and_other_sessions_keep_running() {
        // A blocked subscriber on one session must not hold up another session's
        // Down, and a session that flaps while its Down is still owed owes it once.
        let stuck = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let free = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3));
        let filler = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 99));
        let (stuck_tx, mut stuck_rx) = mpsc::channel(1);
        stuck_tx.try_send(at(filler).to).unwrap();
        let (free_tx, mut free_rx) = mpsc::channel(1);
        let mut sessions = HashMap::new();
        sessions.insert(at(stuck), session_for(stuck, 1, stuck_tx).await);
        sessions.insert(at(free), session_for(free, 2, free_tx).await);
        bring_up(&mut sessions, at(stuck));
        bring_up(&mut sessions, at(free));

        expire(&mut sessions, at(stuck));
        expire(&mut sessions, at(free));
        pass(&mut sessions);
        assert_eq!(free_rx.try_recv().ok(), Some(at(free).to));

        // The stuck peer comes back and fails again before its subscriber drained.
        bring_up(&mut sessions, at(stuck));
        expire(&mut sessions, at(stuck));
        pass(&mut sessions);
        assert_eq!(sessions[&at(stuck)].sess.state(), State::Down);

        assert_eq!(stuck_rx.try_recv().ok(), Some(at(filler).to));
        pass(&mut sessions);
        assert_eq!(stuck_rx.try_recv().ok(), Some(at(stuck).to));
        pass(&mut sessions);
        assert!(
            stuck_rx.try_recv().is_err(),
            "one owed Down, delivered once"
        );
    }

    /// The far end of a session as FRR's bfdd runs it: Init and Up are answered by the
    /// RFC 5880 §6.8.6 FSM, going Up starts a Poll Sequence that advertises the fast
    /// timers at once, and the periodic transmissions stay at the 1 s rate of a session
    /// that is not Up until the Final arrives. With `polls` off it announces the same
    /// timers without a Poll and uses them at once.
    struct SimulatedPeer {
        sock: UdpSocket,
        state: State,
        polls: bool,
        polling: bool,
        remote_discr: u32,
        /// The jitter applied to every interval, in percent of it.
        jitter: u64,
        next_tx: Instant,
        /// Finals received while a Poll Sequence was running.
        finals: usize,
        /// Longest silence of the other end between two packets once it was Up.
        last_heard: Option<Instant>,
        longest_gap: Duration,
    }

    const PEER_DISCR: u32 = 0xbeef;

    impl SimulatedPeer {
        fn interval(&self) -> Duration {
            let fast = self.state == State::Up && !self.polling;
            let base = if fast { 300_000 } else { 1_000_000 };
            Duration::from_micros(base * self.jitter / 100)
        }

        fn packet(&self, final_: bool) -> Vec<u8> {
            let us = if self.state == State::Up {
                300_000
            } else {
                1_000_000
            };
            ControlPacket {
                diag: Diag::None,
                state: self.state,
                poll: self.polling && !final_,
                final_,
                cpi: false,
                demand: false,
                detect_mult: 3,
                my_discr: PEER_DISCR,
                your_discr: self.remote_discr,
                desired_min_tx: us,
                required_min_rx: us,
                required_min_echo_rx: 0,
                auth_present: false,
            }
            .encode()
            .to_vec()
        }

        /// Read what the session under test has sent; returns the immediate answers.
        fn receive(&mut self) -> Vec<Vec<u8>> {
            let mut out = Vec::new();
            let mut buf = [0u8; 128];
            while let Ok(n) = self.sock.recv(&mut buf) {
                let pkt = ControlPacket::decode(&buf[..n]).expect("a valid packet");
                self.remote_discr = pkt.my_discr;
                let now = Instant::now();
                if let Some(last) = self.last_heard {
                    self.longest_gap = self.longest_gap.max(now - last);
                }
                self.last_heard = (pkt.state == State::Up).then_some(now);
                match (self.state, pkt.state) {
                    (State::Down, State::Down) => self.state = State::Init,
                    (State::Down, State::Init) | (State::Init, State::Init | State::Up) => {
                        self.state = State::Up;
                        self.polling = self.polls;
                        if !self.polls {
                            self.next_tx = now + self.interval();
                        }
                        out.push(self.packet(false));
                    }
                    (State::Up, State::Down) => {
                        self.state = State::Down;
                        self.polling = false;
                        self.remote_discr = 0;
                    }
                    _ => {}
                }
                if pkt.final_ && self.polling {
                    self.finals += 1;
                    self.polling = false;
                    self.next_tx = now + self.interval();
                }
                if pkt.poll {
                    out.push(self.packet(true));
                }
            }
            out
        }
    }

    /// How a simulated run starts.
    #[derive(Clone, Copy)]
    struct Setup {
        /// The peer announces its fast timers in a Poll Sequence.
        polls: bool,
        /// The peer's Down is heard first, so the session under test comes Up through
        /// Init; otherwise the peer is the one in Init and it goes from Down to Up.
        peer_first: bool,
    }

    /// Run a session against a [`SimulatedPeer`] on the paused clock for `run_for`, the
    /// way [`run`] drives it. Returns the peer, how often the session went down, its
    /// final state and the state it last came Up from.
    async fn run_against_peer(
        setup: Setup,
        discr: u32,
        jitter: u64,
        run_for: Duration,
    ) -> (SimulatedPeer, usize, State, State) {
        let addr = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let key = at(addr);
        let sock = receiver();
        let far = sock.try_clone().unwrap();
        let mut open = |_: SessionKey, _: Source| connected(&far);
        let (notify, mut down) = mpsc::channel(64);
        let mut session = session_for(addr, discr, notify).await;
        session.next_tx = Instant::now();
        let mut sessions = HashMap::from([(key, session)]);
        let mut peer = SimulatedPeer {
            sock,
            state: State::Down,
            polls: setup.polls,
            polling: false,
            remote_discr: 0,
            jitter,
            next_tx: Instant::now() + Duration::from_millis(400),
            finals: 0,
            last_heard: None,
            longest_gap: Duration::ZERO,
        };
        let end = Instant::now() + run_for;
        if setup.peer_first {
            on_receive(&mut sessions, &peer.packet(false), key);
        }
        service(&mut sessions, &mut open);
        let mut up_from = sessions[&key].sess.state();
        loop {
            // Deliver everything in flight before the clock moves.
            loop {
                let answers = peer.receive();
                if answers.is_empty() {
                    break;
                }
                for a in answers {
                    if sessions[&key].sess.state() != State::Up {
                        up_from = sessions[&key].sess.state();
                    }
                    on_receive(&mut sessions, &a, key);
                    service(&mut sessions, &mut open);
                }
            }
            let next = next_wakeup(&sessions).unwrap().min(peer.next_tx).min(end);
            tokio::time::advance(next.saturating_duration_since(Instant::now())).await;
            if Instant::now() >= end {
                break;
            }
            if Instant::now() >= peer.next_tx {
                let pkt = peer.packet(false);
                peer.next_tx = Instant::now() + peer.interval();
                if sessions[&key].sess.state() != State::Up {
                    up_from = sessions[&key].sess.state();
                }
                on_receive(&mut sessions, &pkt, key);
            }
            service(&mut sessions, &mut open);
        }
        let mut downs = 0;
        while down.try_recv().is_ok() {
            downs += 1;
        }
        (peer, downs, sessions[&key].sess.state(), up_from)
    }

    /// Run `setup` over every jitter factor of ours and a range of the peer's, and check
    /// that the session comes Up from `up_from`, never goes down, and from then on never
    /// leaves the peer without a packet for longer than the interval it accepts.
    async fn assert_stays_up(setup: Setup, up_from: State) {
        let mut fell = Vec::new();
        let mut late = Vec::new();
        for discr in 1..=16 {
            for jitter in [75, 82, 90, 95, 100] {
                let (peer, downs, state, from) =
                    run_against_peer(setup, discr, jitter, Duration::from_secs(20)).await;
                if downs > 0 || state != State::Up || peer.finals != usize::from(setup.polls) {
                    fell.push((discr, jitter));
                } else {
                    assert_eq!(from, up_from, "the path to Up this case is about");
                }
                if peer.longest_gap > Duration::from_millis(300) {
                    late.push((discr, jitter, peer.longest_gap));
                }
            }
        }
        assert!(
            fell.is_empty(),
            "went down with (discr, jitter %): {fell:?}"
        );
        assert!(late.is_empty(), "transmitted too late: {late:?}");
    }

    /// A peer that advertises its fast timers in a Poll Sequence while it still sends at
    /// 1 s needs the Final before the (already short) Detection Time runs out (RFC 5880
    /// §6.8.7), whatever the jitter on either side.
    #[tokio::test(start_paused = true)]
    async fn a_session_stays_up_with_a_peer_that_is_slow_until_its_poll_is_answered() {
        let setup = Setup {
            polls: true,
            peer_first: false,
        };
        assert_stays_up(setup, State::Down).await;
    }

    /// The same peer, heard first: the session comes Up through Init, on the very packet
    /// that carries the Poll.
    #[tokio::test(start_paused = true)]
    async fn a_session_coming_up_through_init_answers_the_poll_too() {
        let setup = Setup {
            polls: true,
            peer_first: true,
        };
        assert_stays_up(setup, State::Init).await;
    }

    /// A peer that lowers its Required Min RX Interval without a Poll gets no Final to
    /// hurry the next packet; the new interval alone must (RFC 5880 §6.8.3).
    #[tokio::test(start_paused = true)]
    async fn a_receive_interval_lowered_without_a_poll_is_used_at_once() {
        let setup = Setup {
            polls: false,
            peer_first: false,
        };
        assert_stays_up(setup, State::Down).await;
    }

    /// A Control packet of the far end, addressed to the session with `your_discr`.
    fn peer_packet(state: State, poll: bool, your_discr: u32, min_rx_ms: u32) -> Vec<u8> {
        ControlPacket {
            diag: Diag::None,
            state,
            poll,
            final_: false,
            cpi: false,
            demand: false,
            detect_mult: 3,
            my_discr: PEER_DISCR,
            your_discr,
            desired_min_tx: 300_000,
            required_min_rx: min_rx_ms * 1000,
            required_min_echo_rx: 0,
            auth_present: false,
        }
        .encode()
        .to_vec()
    }

    /// RFC 5880 §6.8.3: a reduced Required Min RX Interval moves the packet already
    /// scheduled, counted from the last transmission; an unchanged one does not.
    #[tokio::test(start_paused = true)]
    async fn a_changed_receive_interval_reschedules_the_next_transmission() {
        let peer = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let key = at(peer);
        let (notify, _rx) = mpsc::channel(1);
        let mut sessions = HashMap::from([(key, session_for(peer, 16, notify).await)]);
        // Discriminator 16 has a jitter factor of 75 %.
        on_receive(
            &mut sessions,
            &peer_packet(State::Init, false, 16, 1000),
            key,
        );
        let sent = Instant::now();
        pass(&mut sessions);
        assert_eq!(sessions[&key].next_tx, sent + Duration::from_millis(750));

        tokio::time::advance(Duration::from_millis(100)).await;
        on_receive(&mut sessions, &peer_packet(State::Up, false, 16, 300), key);
        assert_eq!(sessions[&key].next_tx, sent + Duration::from_millis(225));

        tokio::time::advance(Duration::from_millis(50)).await;
        on_receive(&mut sessions, &peer_packet(State::Up, false, 16, 300), key);
        assert_eq!(sessions[&key].next_tx, sent + Duration::from_millis(225));

        // A Poll is answered without waiting for the timer (§6.8.7).
        on_receive(&mut sessions, &peer_packet(State::Up, true, 16, 300), key);
        assert!(sessions[&key].next_tx <= Instant::now());
    }

    /// RFC 5880 §6.8.6: Your Discriminator selects the session. A packet that still
    /// carries the discriminator of a session that was removed must not bring its
    /// successor Up nor keep it alive.
    #[tokio::test]
    async fn a_packet_for_a_former_session_is_discarded() {
        let peer = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let key = at(peer);
        let (notify, _rx) = mpsc::channel(1);
        let mut sessions = HashMap::from([(key, session_for(peer, 8, notify).await)]);
        for state in [State::Init, State::Up] {
            on_receive(&mut sessions, &peer_packet(state, true, 7, 300), key);
            let s = &sessions[&key];
            assert_eq!(s.sess.state(), State::Down);
            assert_eq!(s.sess.remote_discr(), 0);
            assert!(s.detect_deadline.is_none());
        }
        // The peer starts over with Your Discriminator zero, which is ours to take.
        on_receive(&mut sessions, &peer_packet(State::Down, false, 0, 300), key);
        assert_eq!(sessions[&key].sess.state(), State::Init);
    }

    /// A peer that was heard while the session was down and then fell silent: the
    /// elapsed detection timer is disarmed, or the runner would wake at once for ever.
    #[tokio::test(start_paused = true)]
    async fn an_elapsed_detection_time_on_a_down_session_does_not_spin_the_runner() {
        let peer = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let key = at(peer);
        let (notify, _rx) = mpsc::channel(1);
        let mut sessions = HashMap::from([(key, session_for(peer, 1, notify).await)]);
        on_receive(
            &mut sessions,
            &peer_packet(State::AdminDown, false, 0, 300),
            key,
        );
        assert_eq!(sessions[&key].sess.state(), State::Down);
        tokio::time::advance(Duration::from_secs(2)).await;
        pass(&mut sessions);
        assert_eq!(sessions[&key].sess.remote_discr(), 0, "§6.8.1");
        assert!(next_wakeup(&sessions).unwrap() > Instant::now());
    }

    /// RFC 5882 §4.2: the far end taking BFD administratively down says nothing about
    /// the path, so the routing protocols are not told to drop the neighbour.
    #[tokio::test]
    async fn a_neighbour_going_admin_down_is_not_reported_as_a_failure() {
        let peer = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let key = at(peer);
        let (notify, mut rx) = mpsc::channel(4);
        let mut sessions = HashMap::from([(key, session_for(peer, 1, notify).await)]);
        bring_up(&mut sessions, key);
        on_receive(
            &mut sessions,
            &peer_packet(State::AdminDown, false, 1, 300),
            key,
        );
        assert_eq!(sessions[&key].sess.state(), State::Down);
        assert!(rx.try_recv().is_err(), "no Down for an administrative one");

        // A Down the neighbour signals is one.
        bring_up(&mut sessions, key);
        on_receive(&mut sessions, &peer_packet(State::Down, false, 1, 300), key);
        assert_eq!(rx.try_recv().ok(), Some(at(peer).to));
    }

    const LINK: u32 = 7;

    fn arrival(src: &str, ttl: Option<u8>, ifindex: Option<u32>) -> Received {
        Received {
            len: 24,
            src: src.parse().unwrap(),
            ttl,
            ifindex,
            dst: None,
        }
    }

    /// Feed a session that is Up a forged Down as it arrives in `rx`; returns the state
    /// after it, whether the Detection Time was extended, and the two discard counts.
    async fn forge_down(rx: Received, auth: Option<AuthState>) -> (State, bool, (u64, u64)) {
        let scope = match rx.src {
            SocketAddr::V6(a) => a.scope_id(),
            SocketAddr::V4(_) => 0,
        };
        let key = SessionKey::single_hop(Target::new(rx.src.ip(), scope, RT_TABLE_MAIN));
        let (notify, mut down) = mpsc::channel(4);
        let mut session = session_for(key.to.peer, 1, notify).await;
        session.auth = auth;
        // Up without a packet of its own, so an authenticated session needs no digest.
        session
            .sess
            .on_packet(&ControlPacket::decode(&peer_packet(State::Init, false, 1, 300)).unwrap());
        assert_eq!(session.sess.state(), State::Up);
        let deadline = Instant::now() + Duration::from_millis(500);
        session.detect_deadline = Some(deadline);
        let mut sessions = HashMap::from([(key, session)]);
        let mut discards = Discards::default();
        let pkt = peer_packet(State::Down, false, 1, 300);
        on_datagram(
            &mut sessions,
            &mut discards,
            &pkt,
            (RT_TABLE_MAIN, Hops::Single),
            &rx,
            &mut |_, i| i == LINK,
        );
        let s = &sessions[&key];
        assert_eq!(s.sess.state() == State::Down, down.try_recv().is_ok());
        (
            s.sess.state(),
            s.detect_deadline != Some(deadline),
            (discards.ttl, discards.interface),
        )
    }

    /// RFC 5881 §5: only 255 proves that a packet came from the link. Anything else must
    /// neither take the session down nor hold it up, over IPv4, IPv6 and link-local.
    #[tokio::test]
    async fn a_packet_with_a_ttl_other_than_255_does_not_reach_the_session() {
        let peers = ["10.0.0.2:49152", "[2001:db8::2]:49152", "[fe80::2%7]:49152"];
        for src in peers {
            for ttl in [Some(254), Some(64), Some(0), None] {
                let got = forge_down(arrival(src, ttl, Some(LINK)), None).await;
                assert_eq!(got, (State::Up, false, (1, 0)), "{src} with TTL {ttl:?}");
            }
            // The same packet with 255 is the neighbour's, and does take it down.
            let got = forge_down(arrival(src, Some(255), Some(LINK)), None).await;
            assert_eq!(got, (State::Down, true, (0, 0)), "{src}");
        }
    }

    #[tokio::test]
    async fn a_packet_on_another_interface_does_not_reach_the_session() {
        for src in ["10.0.0.2:49152", "[2001:db8::2]:49152"] {
            for ifindex in [Some(LINK + 1), None] {
                let got = forge_down(arrival(src, Some(255), ifindex), None).await;
                assert_eq!(got, (State::Up, false, (0, 1)), "{src} on {ifindex:?}");
            }
        }
    }

    /// An authenticated session makes the same check, and makes it before the digest.
    #[tokio::test]
    async fn an_authenticated_session_checks_the_ttl_too() {
        let auth = AuthConfig {
            auth_type: wren_bfd::AuthType::MeticulousKeyedSha1,
            key_id: 1,
            secret: b"secret".to_vec(),
        };
        let rx = arrival("10.0.0.2:49152", Some(254), Some(LINK));
        let got = forge_down(rx, Some(auth.new_state(3))).await;
        assert_eq!(got, (State::Up, false, (1, 0)));
    }

    /// A flood from another link with the peer's address, timed to win every race, must
    /// not shut the peer out, whenever the addresses are read again.
    #[tokio::test(start_paused = true)]
    async fn a_flood_on_another_interface_does_not_shut_the_peer_out() {
        let good = arrival("10.0.0.2:49152", Some(255), Some(LINK));
        let bad = arrival("10.0.0.2:49152", Some(255), Some(LINK + 1));
        let key = at(good.src.ip());
        use crate::bfd_rx::{Interfaces, LinkAddr, Links};
        struct OneLink;
        impl crate::bfd_rx::LinkSource for OneLink {
            fn interfaces(&self) -> io::Result<Interfaces> {
                Ok(Interfaces {
                    addrs: vec![LinkAddr {
                        ifindex: LINK,
                        addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                        prefix_len: 24,
                    }],
                    ..Default::default()
                })
            }
            fn egress(&self, _peer: IpAddr) -> Option<u32> {
                Some(LINK)
            }
        }
        let mut links = Links::default();
        let mut on_link = |key: SessionKey, i: u32| links.accept(key.to.peer, i, None, &OneLink);
        for ms in (0..30_000).step_by(100) {
            for _ in 0..3 {
                assert_eq!(admit(key, 1, &bad, &mut on_link), Err(Discard::Interface));
            }
            assert_eq!(admit(key, 1, &good, &mut on_link), Ok(()), "after {ms} ms");
            tokio::time::advance(Duration::from_millis(100)).await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn discards_are_counted_one_by_one_and_logged_once_per_interval() {
        let rx = arrival("10.0.0.2:49152", Some(254), Some(LINK));
        let mut d = Discards::default();
        assert_eq!(render_discards(&d), "");
        assert!(d.note(Discard::Ttl, rx.src.ip(), &rx));
        for _ in 0..99 {
            assert!(!d.note(Discard::Ttl, rx.src.ip(), &rx));
        }
        assert!(!d.note(Discard::Interface, rx.src.ip(), &rx));
        tokio::time::advance(DISCARD_LOG_INTERVAL).await;
        assert!(d.note(Discard::Ttl, rx.src.ip(), &rx));
        assert_eq!(
            render_discards(&d),
            "discarded packets: 101 with a TTL other than 255, 1 on another interface\n"
        );
    }

    /// An Echo counts only if it is one of ours that the neighbour returned. The
    /// neighbour's own Echo can carry our discriminator.
    #[tokio::test]
    async fn only_our_own_returned_echo_keeps_the_echo_function_alive() {
        let ours = Ipv4Addr::new(10, 0, 0, 1);
        let peer = Ipv4Addr::new(10, 0, 0, 2);
        let key = at(IpAddr::V4(peer));
        let returned = |from: Ipv4Addr, discr: u32, seq: u64, ttl: u8, ifindex: u32| {
            let mut pkt = bfd_echo::build_echo(from, discr, seq);
            pkt[8] = ttl; // the checksum is the kernel's business, not the parser's
            (pkt, ifindex)
        };
        let next = 5000;
        let cases = [
            (returned(ours, 1, next - 1, 254, LINK), true, "ours, looped"),
            (
                returned(ours, 1, next - 1, 255, LINK),
                true,
                "not decremented",
            ),
            (
                returned(ours, 1, next - ECHO_WINDOW, 254, LINK),
                true,
                "the oldest outstanding",
            ),
            (
                returned(peer, 1, next - 1, 255, LINK),
                false,
                "the neighbour's own",
            ),
            (
                returned(ours, 2, next - 1, 254, LINK),
                false,
                "another session's",
            ),
            (
                returned(ours, 1, next - 1, 253, LINK),
                false,
                "from beyond the link",
            ),
            (
                returned(ours, 1, next - 1, 254, LINK + 1),
                false,
                "another interface",
            ),
            (returned(ours, 1, next, 254, LINK), false, "not sent yet"),
            (
                returned(ours, 1, next - ECHO_WINDOW - 1, 254, LINK),
                false,
                "long gone",
            ),
        ];
        for ((pkt, ifindex), counts, what) in cases {
            let (notify, _rx) = mpsc::channel(1);
            let mut s = session_for(key.to.peer, 1, notify).await;
            s.echo = Some(EchoState {
                ifindex: LINK,
                ifname: "test".into(),
                our_ip: ours.into(),
                dst_mac: None,
                seq: next,
                next_tx: Instant::now(),
                last_rx: None,
                params: EchoParams {
                    interval_us: 100_000,
                    detect_mult: 3,
                },
            });
            let mut sessions = HashMap::from([(key, s)]);
            on_echo_receive(&mut sessions, &pkt, ifindex);
            let echo = sessions[&key].echo.as_ref().unwrap();
            assert_eq!(echo.last_rx.is_some(), counts, "{what}");
        }
    }

    #[tokio::test]
    async fn an_owed_down_wakes_the_runner_soon_and_is_dropped_on_deregister() {
        let peer = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let (notify, _rx) = mpsc::channel(1);
        let key = at(peer);
        notify.try_send(key.to).unwrap();
        let mut sessions = HashMap::new();
        sessions.insert(key, session_for(peer, 1, notify).await);
        bring_up(&mut sessions, key);
        expire(&mut sessions, key);
        pass(&mut sessions);
        assert!(sessions[&key].pending_down.contains(&BfdConsumer::Bgp));

        // The retry, not the (slow, pre-Up) transmit interval, sets the next wake-up.
        let wake = next_wakeup(&sessions).unwrap();
        assert!(wake <= Instant::now() + DOWN_RETRY);

        // A consumer that deregisters is no longer owed anything.
        let s = sessions.get_mut(&key).unwrap();
        s.subscribers.remove(&BfdConsumer::Bgp);
        deliver_pending_down(key.to, s);
        assert!(s.pending_down.is_empty());
    }

    /// One address can be a neighbour of BGP in one VRF, of OSPF in another, and on two
    /// links of OSPFv3 and Babel. Whoever loses a session has to learn which one it was, and
    /// nobody else that there was one.
    #[tokio::test]
    async fn a_down_says_which_neighbour_with_that_address_it_was() {
        let cfg = config();
        let v4: IpAddr = "10.0.0.2".parse().unwrap();
        let v6: IpAddr = "2001:db8::2".parse().unwrap();
        let ll: IpAddr = "fe80::2".parse().unwrap();
        for neighbours in [
            // peer, interface, table and protocol of each
            [
                (v4, 0, 100, BfdConsumer::Bgp),
                (v4, 0, 254, BfdConsumer::Ospf),
            ],
            [
                (v6, 0, 100, BfdConsumer::Bgp),
                (v6, 0, 200, BfdConsumer::Isis),
            ],
            [
                (ll, 3, 254, BfdConsumer::Ospf3),
                (ll, 4, 254, BfdConsumer::Ospf3),
            ],
            [
                (ll, 3, 100, BfdConsumer::Babel),
                (ll, 4, 100, BfdConsumer::Babel),
            ],
        ] {
            let mut sessions = HashMap::new();
            let mut downs = HashMap::new();
            for (peer, scope_id, table, consumer) in neighbours {
                // As in the daemon, a protocol has one channel for all its peers.
                let (notify, _) = downs.entry(consumer).or_insert_with(|| mpsc::channel(4));
                let register = BfdCommand::Register {
                    peer,
                    scope_id,
                    table,
                    consumer,
                    notify: notify.clone(),
                    auth: None,
                    path: PathOptions::SINGLE_HOP,
                };
                let peers = &mut Peers::default();
                handle_command(&mut sessions, peers, &cfg, &mut Net1(None), register);
                let to = Target::new(peer, scope_id, table);
                bring_up(&mut sessions, SessionKey::single_hop(to));
            }
            for (peer, scope_id, table, consumer) in neighbours {
                let to = Target::new(peer, scope_id, table);
                expire(&mut sessions, SessionKey::single_hop(to));
                pass(&mut sessions);
                for (protocol, (_, down)) in &mut downs {
                    let expected = (*protocol == consumer).then_some(to);
                    assert_eq!(down.try_recv().ok(), expected, "{protocol:?}");
                    assert!(down.try_recv().is_err(), "{protocol:?}");
                }
                assert!(to.is_neighbour(peer, scope_id));
                let link_local = scope_id != 0;
                assert_eq!(to.is_neighbour(peer, scope_id + 1), !link_local);
            }
        }
    }

    /// RFC 5880 §6.8.1: the sequence number is forgotten once nothing was accepted for twice
    /// the Detection Time. A neighbour that has restarted with another one is refused until
    /// then, however often it tries, and accepted afterwards. Within that time no recorded
    /// packet is accepted either.
    #[tokio::test(start_paused = true)]
    async fn an_authenticated_neighbour_can_restart_but_not_be_replayed() {
        let auth = AuthConfig {
            auth_type: wren_bfd::AuthType::MeticulousKeyedSha1,
            key_id: 1,
            secret: b"secret".to_vec(),
        };
        let packet = |peer: &mut AuthState| {
            let mandatory = peer_packet(State::Down, false, 0, 300);
            peer.append(mandatory[..].try_into().unwrap())
        };
        let key = at("10.0.0.2".parse().unwrap());
        let (notify, _rx) = mpsc::channel(1);
        let mut session = session_for(key.to.peer, 1, notify).await;
        session.auth = Some(auth_state(&auth, 3));
        let mut sessions = HashMap::from([(key, session)]);
        let mut accepted = |packet: &[u8]| {
            // Only an accepted packet arms the detection timer.
            sessions.get_mut(&key).unwrap().detect_deadline = None;
            on_receive(&mut sessions, packet, key);
            sessions[&key].detect_deadline.is_some()
        };

        let mut peer = auth.new_state(3).starting_at(5_000_000);
        let recorded = [packet(&mut peer), packet(&mut peer)];
        assert!(recorded.iter().all(|p| accepted(p)));

        // The Detection Time is 3 x 300 ms.
        let mut restarted = auth.new_state(3).starting_at(77);
        for _ in 0..17 {
            tokio::time::advance(Duration::from_millis(100)).await;
            assert!(!accepted(&packet(&mut restarted)));
            assert!(!recorded.iter().any(|p| accepted(p)), "a replay");
        }
        tokio::time::advance(Duration::from_millis(100)).await;
        assert!(accepted(&packet(&mut restarted)), "after 1800 ms");
        assert!(!recorded.iter().any(|p| accepted(p)), "a replay");
    }

    /// Once the sequence number is forgotten a recording is fresh again. It must not bring
    /// the session Up: the packets name a session that has ended.
    #[tokio::test(start_paused = true)]
    async fn a_recording_does_not_bring_a_failed_session_up() {
        let auth = AuthConfig {
            auth_type: wren_bfd::AuthType::MeticulousKeyedSha1,
            key_id: 1,
            secret: b"secret".to_vec(),
        };
        let key = at("10.0.0.2".parse().unwrap());
        let (notify, _rx) = mpsc::channel(1);
        let mut session = session_for(key.to.peer, 7, notify).await;
        session.auth = Some(auth_state(&auth, 3));
        let mut sessions = HashMap::from([(key, session)]);
        let mut peer = auth.new_state(3).starting_at(5_000_000);
        let recording = [(State::Down, 0), (State::Init, 7), (State::Up, 7)].map(|(state, to)| {
            let mandatory = peer_packet(state, false, to, 300);
            peer.append(mandatory[..].try_into().unwrap())
        });
        let play = |sessions: &mut HashMap<_, _>| {
            for packet in &recording {
                on_receive(sessions, packet, key);
            }
            sessions[&key].sess.state()
        };
        assert_eq!(play(&mut sessions), State::Up);
        tokio::time::advance(Duration::from_millis(900)).await;
        service(&mut sessions, &mut |_, _| bail!("no socket"));
        assert_eq!(sessions[&key].sess.state(), State::Down);
        assert_eq!(play(&mut sessions), State::Down, "in the old order");
        let discr = sessions[&key].sess.local_discr();
        assert_eq!(discr, 7, "the neighbour is told by the session it knows");
        tokio::time::advance(Duration::from_millis(900)).await;
        // Of the recording only the first packet counts, as it names nobody.
        assert_eq!(play(&mut sessions), State::Init);
        assert_ne!(sessions[&key].sess.local_discr(), 7);
        assert!(sessions[&key].next_tx <= Instant::now(), "told at once");
    }

    /// RFC 5880 §6.8.1: bfd.XmitAuthSeq starts at a random value.
    #[test]
    fn the_transmit_sequence_number_starts_anywhere() {
        let auth = AuthConfig {
            auth_type: wren_bfd::AuthType::KeyedSha1,
            key_id: 1,
            secret: b"secret".to_vec(),
        };
        let first = || auth_state(&auth, 3).append(&[0; 24])[28..32].to_vec();
        assert_ne!(first(), first());
    }

    /// A peer that is not told takes the end of a session for a failure of the path.
    #[tokio::test(start_paused = true)]
    async fn a_peer_is_told_that_its_session_was_removed() {
        let peer = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let key = at(peer);
        let cfg = config();
        let deregister = || BfdCommand::Deregister {
            peer,
            scope_id: 0,
            table: RT_TABLE_MAIN,
            local: None,
            consumer: BfdConsumer::Bgp,
        };
        for (state, again, silent_ms, detect_mult, expected) in [
            (State::Up, false, 0, 3, 3),
            (State::Up, false, 590, 3, 3),
            // As many as the peer has to miss.
            (State::Up, false, 0, 5, 5),
            // It has failed, which the peer may not know yet.
            (State::Down, false, 0, 3, 0),
            // It seems to fail right now, with an interval of 300 ms.
            (State::Up, false, 610, 3, 0),
            // A new session with the peer began after the first packet.
            (State::Up, true, 0, 3, 1),
        ] {
            let far = receiver();
            let (notify, _rx) = mpsc::channel(1);
            let mut session = session_for(peer, 1, notify.clone()).await;
            let timing = SessionConfig {
                detect_mult,
                ..cfg.session
            };
            session.sess = Session::new(1, timing);
            session.next_tx = Instant::now();
            let mut sessions = HashMap::from([(key, session)]);
            bring_up(&mut sessions, key);
            service(&mut sessions, &mut |_, _| connected(&far));
            if state == State::Down {
                on_receive(&mut sessions, &peer_packet(State::Down, false, 1, 300), key);
            }
            while far.recv(&mut [0; 64]).is_ok() {}
            tokio::time::advance(Duration::from_millis(silent_ms)).await;

            let peers = &mut Peers::default();
            let start = Instant::now();
            let removed = handle_command(&mut sessions, peers, &cfg, &mut Net1(None), deregister());
            assert!(sessions.is_empty());
            let mut leaving: HashMap<_, _> = removed
                .and_then(|(key, s)| Some((key, leave(s)?)))
                .into_iter()
                .collect();
            if again {
                sessions.insert(key, session_for(peer, 2, notify).await);
            }
            while let Some(next) = leaving.values().map(|l| l.s.next_tx).min() {
                tokio::time::advance(next - Instant::now()).await;
                say_goodbye(&mut leaving, &sessions);
            }
            let most = Duration::from_millis(300) * (detect_mult - 1).into();
            assert!(start.elapsed() < most, "{state:?}");
            let mut buf = [0; 64];
            let mut count = 0;
            while let Ok(len) = far.recv(&mut buf) {
                let pkt = ControlPacket::decode(&buf[..len]).unwrap();
                assert_eq!(pkt.state, State::AdminDown);
                assert_eq!(pkt.diag, Diag::AdministrativelyDown);
                assert_ne!(pkt.your_discr, 0, "or the peer discards it");
                count += 1;
            }
            assert_eq!(
                count, expected,
                "{state:?} {again} {silent_ms} {detect_mult}"
            );
        }
    }

    fn config() -> BfdConfig {
        let timing = |ms: u32| SessionConfig {
            desired_min_tx_us: ms * 1000,
            required_min_rx_us: ms * 1000,
            detect_mult: 3,
        };
        BfdConfig {
            session: timing(300),
            multihop: timing(1000),
            auth: None,
            echo: None,
        }
    }

    /// A network that says whether a peer is connected, the same for all of them.
    struct Net1(Option<bool>);

    impl Network for Net1 {
        fn table(&self, table: u32) -> u32 {
            table
        }
        fn connected(&mut self, _: Target) -> Option<bool> {
            self.0
        }
    }

    const FAR4: &str = "192.0.2.2";
    const FAR6: &str = "2001:db8:2::2";

    /// Multihop where nothing says otherwise.
    fn auto(local: Option<&str>) -> PathOptions {
        PathOptions {
            reach: Reach::Auto,
            local: local.map(|l| l.parse().unwrap()),
            min_ttl: 1,
            limited: false,
        }
    }

    /// The engine without its sockets.
    struct Engine {
        sessions: HashMap<SessionKey, PeerSession>,
        peers: Peers,
        net: Net1,
        notify: mpsc::Sender<Target>,
        down: mpsc::Receiver<Target>,
    }

    impl Engine {
        fn new(connected: bool) -> Engine {
            let (notify, down) = mpsc::channel(8);
            Engine {
                sessions: HashMap::new(),
                peers: Peers::default(),
                net: Net1(Some(connected)),
                notify,
                down,
            }
        }

        /// Returns the session the command ended.
        fn command(&mut self, command: BfdCommand) -> Option<(SessionKey, PeerSession)> {
            let (sessions, peers) = (&mut self.sessions, &mut self.peers);
            handle_command(sessions, peers, &config(), &mut self.net, command)
        }

        fn register(
            &mut self,
            peer: &str,
            path: PathOptions,
            auth: Option<AuthConfig>,
        ) -> Option<(SessionKey, PeerSession)> {
            self.command(BfdCommand::Register {
                peer: peer.parse().unwrap(),
                scope_id: 0,
                table: RT_TABLE_MAIN,
                consumer: BfdConsumer::Bgp,
                notify: self.notify.clone(),
                auth,
                path,
            })
        }

        /// The one session there is.
        fn only(&self) -> (SessionKey, &PeerSession) {
            assert_eq!(self.sessions.len(), 1);
            let (key, s) = self.sessions.iter().next().unwrap();
            (*key, s)
        }

        /// One pass of the runner, with sockets that send from `local`. Returns the
        /// addresses the sessions asked to send from.
        fn pass(&mut self, local: &str) -> Vec<Option<IpAddr>> {
            place_again(
                &mut self.sessions,
                &mut self.peers,
                &config(),
                &mut self.net,
            );
            let far = receiver();
            let mut asked = Vec::new();
            service(&mut self.sessions, &mut |_, from| {
                asked.push(from.addr);
                let tx = UdpSocket::bind((from.addr.unwrap_or(local.parse()?), 0))?;
                tx.connect(far.local_addr()?)?;
                Ok(Opened { tx, echo: None })
            });
            asked
        }

        /// Hand over a packet as it arrived on the port for sessions of kind `hops`.
        fn receive(
            &mut self,
            hops: Hops,
            src: &str,
            dst: &str,
            ttl: u8,
            packet: &[u8],
        ) -> Discards {
            let rx = Received {
                len: packet.len(),
                src: SocketAddr::new(src.parse().unwrap(), 49152),
                ttl: Some(ttl),
                ifindex: Some(LINK),
                dst: Some(dst.parse().unwrap()),
            };
            let mut discards = Discards::default();
            let arrival = (RT_TABLE_MAIN, hops);
            let sessions = &mut self.sessions;
            on_datagram(
                sessions,
                &mut discards,
                packet,
                arrival,
                &rx,
                &mut |_, _| true,
            );
            discards
        }
    }

    /// The peer's first packet: Your Discriminator is zero, so the addresses and the port
    /// decide whose it is (RFC 5883 §4.1).
    #[tokio::test]
    async fn a_first_packet_finds_the_session_with_both_addresses_and_the_same_kind() {
        for (peer, ours, other) in [
            (FAR4, "127.0.0.1", "127.0.0.2"),
            (FAR6, "2001:db8:1::1", "2001:db8:1::2"),
        ] {
            let mut e = Engine::new(false);
            // Two sessions to one peer, from different addresses.
            for local in [ours, other] {
                e.register(peer, auto(Some(local)), None);
            }
            assert_eq!(e.sessions.len(), 2);
            let first = peer_packet(State::Down, false, 0, 300);
            let state = |e: &Engine, local: &str| {
                let to = Target::new(peer.parse().unwrap(), 0, RT_TABLE_MAIN);
                let key = SessionKey::multihop(to, Some(local.parse().unwrap()));
                e.sessions[&key].sess.state()
            };
            // On the port for single-hop, to a third address, from another sender.
            assert_eq!(e.receive(Hops::Single, peer, ours, 255, &first).total(), 0);
            let third = if peer == FAR4 {
                "127.0.0.3"
            } else {
                "2001:db8:1::3"
            };
            assert_eq!(e.receive(Hops::Multi, peer, third, 255, &first).address, 1);
            assert_eq!(e.receive(Hops::Multi, other, ours, 255, &first).total(), 0);
            assert_eq!(
                (state(&e, ours), state(&e, other)),
                (State::Down, State::Down)
            );

            assert_eq!(e.receive(Hops::Multi, peer, ours, 255, &first).total(), 0);
            assert_eq!(
                (state(&e, ours), state(&e, other)),
                (State::Init, State::Down)
            );
        }
    }

    #[tokio::test]
    async fn a_multihop_packet_does_not_reach_a_single_hop_session() {
        let mut e = Engine::new(true);
        e.register(FAR4, auto(None), None);
        e.pass("127.0.0.1");
        let first = peer_packet(State::Down, false, 0, 300);
        assert_eq!(
            e.receive(Hops::Multi, FAR4, "127.0.0.1", 255, &first)
                .total(),
            0
        );
        assert_eq!(e.only().1.sess.state(), State::Down);
        e.receive(Hops::Single, FAR4, "127.0.0.1", 255, &first);
        assert_eq!(e.only().1.sess.state(), State::Init);
    }

    /// The TTL a packet arrived with tells how far it came.
    #[tokio::test]
    async fn a_multihop_packet_needs_the_minimum_ttl() {
        for (peer, ours) in [(FAR4, "127.0.0.1"), (FAR6, "2001:db8:1::1")] {
            let mut e = Engine::new(false);
            let limited = PathOptions {
                min_ttl: 253,
                ..auto(Some(ours))
            };
            e.register(peer, limited, None);
            let key = e.only().0;
            bring_up(&mut e.sessions, key);
            let discr = e.only().1.sess.local_discr();
            let forged = peer_packet(State::Down, false, discr, 300);
            for ttl in [252, 64, 1] {
                assert_eq!(e.receive(Hops::Multi, peer, ours, ttl, &forged).low_ttl, 1);
                assert_eq!(e.only().1.sess.state(), State::Up, "{peer} TTL {ttl}");
            }
            // A new limit applies to the running session.
            let wider = PathOptions {
                min_ttl: 64,
                ..limited
            };
            e.register(peer, wider, None);
            assert_eq!(e.only().1.sess.state(), State::Up, "not started over");
            assert_eq!(e.receive(Hops::Multi, peer, ours, 63, &forged).low_ttl, 1);
            assert_eq!(e.receive(Hops::Multi, peer, ours, 64, &forged).total(), 0);
            assert_eq!(e.only().1.sess.state(), State::Down);
        }
    }

    /// The kind of session is a matter of the addresses there are, which may come late. A
    /// session that is Up is not turned into another one.
    #[tokio::test(start_paused = true)]
    async fn the_kind_is_decided_again_only_while_the_session_is_not_up() {
        let mut e = Engine::new(false);
        e.register(FAR4, auto(Some("127.0.0.1")), None);
        e.pass("127.0.0.1");
        let (key, s) = e.only();
        assert_eq!(key.hops, Hops::Multi);
        assert!(s.sess.transmit_interval_us() >= 750_000);

        // The address on the peer's network appears.
        e.net = Net1(Some(true));
        tokio::time::advance(Duration::from_secs(1)).await;
        e.pass("127.0.0.1");
        let key = e.only().0;
        assert_eq!(key.hops, Hops::Single);

        // It goes again while the session is Up, and then the session as well.
        bring_up(&mut e.sessions, key);
        e.net = Net1(Some(false));
        tokio::time::advance(Duration::from_millis(500)).await;
        e.pass("127.0.0.1");
        assert_eq!(e.only().0, key);
        expire(&mut e.sessions, key);
        e.pass("127.0.0.1");
        assert_eq!(e.down.try_recv().ok(), Some(key.to));
        tokio::time::advance(Duration::from_secs(1)).await;
        e.pass("127.0.0.1");
        assert_eq!(e.only().0.hops, Hops::Multi);
    }

    /// Two protocols can want different things of one peer.
    #[tokio::test]
    async fn an_igp_and_bgp_share_the_session_on_the_link_only() {
        for (connected, sessions) in [(true, 1), (false, 2)] {
            let mut e = Engine::new(connected);
            e.register(FAR4, auto(None), None);
            e.command(BfdCommand::Register {
                peer: FAR4.parse().unwrap(),
                scope_id: 0,
                table: RT_TABLE_MAIN,
                consumer: BfdConsumer::Ospf,
                notify: e.notify.clone(),
                auth: None,
                path: PathOptions::SINGLE_HOP,
            });
            assert_eq!(e.sessions.len(), sessions);
            for consumer in [BfdConsumer::Bgp, BfdConsumer::Ospf] {
                e.command(BfdCommand::Deregister {
                    peer: FAR4.parse().unwrap(),
                    scope_id: 0,
                    table: RT_TABLE_MAIN,
                    local: None,
                    consumer,
                });
            }
            assert!(e.sessions.is_empty());
        }
    }

    /// Without `update-source`, BFD comes from where the BGP session does, which need not be
    /// the address the kernel would choose.
    #[tokio::test(start_paused = true)]
    async fn the_address_of_the_bgp_session_is_used_until_the_session_is_up() {
        let mut e = Engine::new(false);
        e.register(FAR4, auto(None), None);
        assert_eq!(e.pass("127.0.0.1"), [None]);
        let bgp = |local: &str| BfdCommand::LocalAddress {
            peer: FAR4.parse().unwrap(),
            table: RT_TABLE_MAIN,
            local: local.parse().unwrap(),
        };
        e.command(bgp("127.0.0.7"));
        tokio::time::advance(Duration::from_secs(1)).await;
        let learned: IpAddr = "127.0.0.7".parse().unwrap();
        assert_eq!(e.pass("127.0.0.1"), [Some(learned)]);
        let first = peer_packet(State::Down, false, 0, 300);
        let before = e.receive(Hops::Multi, FAR4, "127.0.0.1", 255, &first);
        assert_eq!(before.address, 1, "the address used before");

        // Once Up, the session keeps it, also when it needs another socket.
        let key = e.only().0;
        bring_up(&mut e.sessions, key);
        e.command(bgp("127.0.0.8"));
        e.sessions.get_mut(&key).unwrap().tx = None;
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(e.pass("127.0.0.1"), [Some(learned)]);

        // Known before the neighbour is registered.
        let mut e = Engine::new(false);
        e.command(bgp("127.0.0.7"));
        e.register(FAR4, auto(None), None);
        assert_eq!(e.pass("127.0.0.1"), [Some(learned)]);
        // The configured one comes first.
        let mut e = Engine::new(false);
        e.command(bgp("127.0.0.7"));
        e.register(FAR4, auto(Some("127.0.0.9")), None);
        assert_eq!(e.pass("127.0.0.1"), [Some("127.0.0.9".parse().unwrap())]);
    }

    #[tokio::test]
    async fn another_key_starts_the_session_over() {
        let key = |secret: &str| {
            Some(AuthConfig {
                auth_type: wren_bfd::AuthType::KeyedSha1,
                key_id: 1,
                secret: secret.as_bytes().to_vec(),
            })
        };
        let mut e = Engine::new(false);
        e.register(FAR4, auto(None), key("one"));
        let discr = e.only().1.sess.local_discr();
        assert!(e.register(FAR4, auto(None), key("one")).is_none());
        assert_eq!(e.only().1.sess.local_discr(), discr);
        // The old one is still there to tell the peer, which knows the old key only.
        let (_, old) = e.register(FAR4, auto(None), key("two")).unwrap();
        assert_eq!(old.sess.local_discr(), discr);
        let new = e.only().1;
        assert_ne!(new.sess.local_discr(), discr);
        assert!(new.subscribers.contains_key(&BfdConsumer::Bgp));
    }

    #[tokio::test(start_paused = true)]
    async fn a_multihop_socket_is_tried_less_and_less_often() {
        for (connected, pauses) in [(false, [1, 2, 4, 4]), (true, [0, 0, 0, 0])] {
            let mut e = Engine::new(connected);
            e.register(FAR4, auto(None), None);
            for pause in pauses {
                service(&mut e.sessions, &mut |_, _| bail!("no route"));
                let wait = e.only().1.next_tx - Instant::now();
                match pause {
                    0 => assert!(wait <= Duration::from_secs(1), "{wait:?}"),
                    secs => assert_eq!(wait, Duration::from_secs(secs)),
                }
                tokio::time::advance(wait).await;
            }
            // From then on it sends at the usual pace.
            e.pass("127.0.0.1");
            let s = e.only().1;
            assert_eq!(s.tx_failures, 0);
            assert!(s.next_tx - Instant::now() <= Duration::from_secs(1));
        }
    }

    /// Whatever its TTL limit, a multihop session without a key can be taken down by a forged
    /// packet. On a single-hop one it is the limit that does nothing.
    #[tokio::test]
    async fn a_weak_session_is_warned_about_once() {
        let key = Some(AuthConfig {
            auth_type: wren_bfd::AuthType::KeyedSha1,
            key_id: 1,
            secret: b"secret".to_vec(),
        });
        for (connected, limit, auth, expected) in [
            (false, None, None, true),
            (false, Some(2), None, true),
            (false, Some(254), None, true),
            (false, None, key.clone(), false),
            (false, Some(254), key.clone(), false),
            (true, None, None, false),
            (true, Some(254), None, true),
            (true, Some(254), key.clone(), true),
        ] {
            let mut e = Engine::new(connected);
            let path = PathOptions {
                min_ttl: limit.unwrap_or(1),
                limited: limit.is_some(),
                ..auto(None)
            };
            for _ in 0..2 {
                e.register(FAR4, path, auth.clone());
                assert_eq!(e.peers.warned.len(), usize::from(expected), "{limit:?}");
            }
            // A neighbour that is removed and added again is a new one.
            e.command(BfdCommand::Deregister {
                peer: FAR4.parse().unwrap(),
                scope_id: 0,
                table: RT_TABLE_MAIN,
                local: None,
                consumer: BfdConsumer::Bgp,
            });
            assert!(e.sessions.is_empty() && e.peers.warned.is_empty());
        }
    }

    /// The options can come with a reload, to a session that goes on.
    #[tokio::test]
    async fn a_limit_that_is_added_to_a_single_hop_session_is_warned_about() {
        let mut e = Engine::new(true);
        e.register(FAR4, auto(None), None);
        assert!(e.peers.warned.is_empty());
        let path = PathOptions {
            min_ttl: 254,
            limited: true,
            ..auto(None)
        };
        assert!(e.register(FAR4, path, None).is_none(), "the session stays");
        assert_eq!(e.peers.warned.len(), 1);
        e.register(FAR4, auto(None), None);
        assert!(e.peers.warned.is_empty(), "taken out of the configuration");
    }

    /// RFC 5880 §6.3, §9: unique, not zero, and nothing to count up from.
    #[tokio::test]
    async fn discriminators_cannot_be_guessed() {
        let mut e = Engine::new(true);
        for i in 1..=100 {
            e.register(&format!("10.0.0.{i}"), auto(None), None);
        }
        let discrs = e.sessions.values().map(|s| s.sess.local_discr());
        let mut discrs: Vec<u32> = discrs.collect();
        discrs.sort_unstable();
        discrs.dedup();
        assert_eq!(discrs.len(), 100);
        assert_ne!(discrs[0], 0);
        assert!(discrs[99] - discrs[0] > 1 << 24, "{discrs:?}");
    }

    #[test]
    fn metrics_tell_the_kinds_apart() {
        let row = |hops, state| SessionInfo {
            peer: FAR4.parse().unwrap(),
            state,
            local_discr: 1,
            remote_discr: 2,
            tx_ms: 1000,
            detect_ms: 3000,
            diag: Diag::None,
            echo: false,
            table: Some(RT_TABLE_MAIN),
            hops,
            auth: false,
            min_ttl: 1,
            local: Some("192.0.2.1".parse().unwrap()),
        };
        let discards = Discards {
            low_ttl: 3,
            ..Discards::default()
        };
        let rows = [row(Hops::Multi, State::Up), row(Hops::Single, State::Init)];
        let out = render_metrics(&rows, &discards);
        for (hops, up) in [("multi", 1), ("single", 0)] {
            let line = format!("wren_bfd_session_up{{peer=\"192.0.2.2\",local=\"192.0.2.1\",table=\"main\",hops=\"{hops}\"}} {up}\n");
            assert!(out.contains(&line), "{out}");
        }
        assert!(out.contains("wren_bfd_discarded_packets_total{reason=\"min-ttl\"} 3\n"));
        assert_eq!(
            render_discards(&discards),
            "discarded multihop packets: 3 below the minimum TTL, 0 to another local address\n"
        );
    }
}

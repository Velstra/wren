//! # The BFD socket runner (RFC 5880 / RFC 5881)
//!
//! The async transport and timer driver that turns the pure [`wren_bfd::Session`]
//! state machines into live BFD speakers. The protocol *decisions* live in
//! `wren-bfd` (the Control-packet codec and the §6.8.6 FSM); this module does only
//! the I/O and timekeeping the FSM can't:
//!
//! * binds the shared receive sockets on the BFD Control port **3784** — one for
//!   IPv4 (`0.0.0.0`) and one for IPv6 (`[::]`, `IPV6_V6ONLY` so the two coexist) —
//!   and, per peer, a connected transmit socket sending with TTL / hop limit 255;
//! * discards a packet that did not arrive with 255, or not on the interface its peer is
//!   connected to: it was not sent by a neighbour on the link (RFC 5881 §5, §9);
//! * demultiplexes received packets to a session by `(source address, scope)`
//!   — the scope (the receiving interface index) distinguishes IPv6 link-local
//!   peers, which is exactly how OSPFv3 identifies its neighbours;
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
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::{io, mem};

use anyhow::{Context, Result};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::{sleep_until, Duration, Instant};
use tracing::{debug, error, info, warn};

use wren_bfd::{AuthConfig, AuthState, ControlPacket, Diag, Session, SessionConfig, State};

use crate::bfd_echo::{self, EchoSock, ECHO_PORT};
use crate::bfd_rx::{self, Received};
use crate::sockopt::setsockopt_int;

/// The well-known UDP port for single-hop BFD Control packets (RFC 5881 §4).
const CONTROL_PORT: u16 = 3784;

/// The IP TTL / IPv6 hop limit single-hop BFD transmits with, so the receiver can
/// apply the GTSM check that the neighbour is exactly one hop away (RFC 5881 §5).
const SINGLE_HOP_TTL: u32 = 255;

/// How often at most discarded packets are logged. Whoever can send them must not be able
/// to fill the log as well; the counts in `show bfd` stay exact.
const DISCARD_LOG_INTERVAL: Duration = Duration::from_secs(60);

/// How long the outcome of matching a peer's address to an interface is reused, so that
/// not every packet lists the interface addresses. Short for a mismatch, which ends when
/// an address moves; a packet from the wrong interface costs one listing per second.
const LINK_OK_TTL: Duration = Duration::from_secs(10);
const LINK_MISMATCH_TTL: Duration = Duration::from_secs(1);

/// How soon the runner retries a Down notification that a subscriber's full queue
/// refused. Short against every consumer's own failure timers (BFD exists to beat
/// them), long enough that a subscriber which stays behind does not spin the runner.
const DOWN_RETRY: Duration = Duration::from_millis(10);

/// How a session is keyed and demultiplexed: the peer's address plus a scope. The
/// scope is the interface index for an IPv6 **link-local** peer (two links can reuse
/// the same `fe80::` address — the scope keeps their sessions distinct) and `0`
/// otherwise. This is exactly the identity OSPFv3 hands us for a neighbour.
type PeerKey = (IpAddr, u32);

/// The resolved BFD configuration handed to the runner: just the shared session
/// timing, since sessions are created dynamically by registration.
pub struct BfdConfig {
    /// The shared session timing parameters from `[bfd]`.
    pub session: SessionConfig,
    /// Optional shared authentication (RFC 5880 §6.7) applied to every session. When
    /// set, every packet carries an Authentication Section and a received packet must
    /// pass verification; the peer must be configured with the same type and key.
    pub auth: Option<AuthConfig>,
    /// Optional Echo function (RFC 5880 §6.4): when set, every IPv4 session also runs
    /// looped-back Echo packets through the neighbour's forwarding plane, declaring the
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
    /// Track `peer` for `consumer`, notifying `notify` with the peer's address when
    /// the session goes down (after having come up). Creates the session if new;
    /// adds the subscriber if the session already exists.
    Register {
        /// The peer's address (the session's transmit target and demux key).
        peer: IpAddr,
        /// The interface index for an IPv6 link-local peer, `0` otherwise.
        scope_id: u32,
        /// Which protocol is subscribing.
        consumer: BfdConsumer,
        /// Where to report this peer going down.
        notify: mpsc::Sender<IpAddr>,
        /// A per-session authentication override (RFC 5880 §6.7) — e.g. a distinct key
        /// per BGP neighbour. `None` falls back to the global `[bfd]` key. Only honoured
        /// when the session is first created; a session shared by several subscribers
        /// keeps the key of whichever created it.
        auth: Option<AuthConfig>,
    },
    /// Stop tracking `peer` for `consumer`. The session is torn down once no
    /// protocol subscribes to it any more. Only used by the IGP consumers (BGP
    /// registrations are static), so unconstructed when every IGP is compiled out.
    #[cfg_attr(
        not(any(feature = "ospf", feature = "ospf3", feature = "isis")),
        allow(dead_code)
    )]
    Deregister {
        /// The peer's address.
        peer: IpAddr,
        /// The interface index for an IPv6 link-local peer, `0` otherwise.
        scope_id: u32,
        /// Which protocol is unsubscribing.
        consumer: BfdConsumer,
    },
}

/// A `show bfd` query, answered by the BFD task out of the sessions it owns.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BfdQuery {
    /// The live sessions and their current state.
    Sessions,
}

/// A control-socket query plus the channel to answer it on.
pub type BfdQueryRequest = crate::query::QueryRequest<BfdQuery>;

/// One peer's live session: the FSM, its transmit socket, the timer deadlines the
/// runner maintains, and the protocols subscribed to its down notifications.
struct PeerSession {
    peer: IpAddr,
    sess: Session,
    /// Per-session authentication state (RFC 5880 §6.7), `None` for an unauthenticated
    /// session. Holds the transmit/receive sequence numbers, so it lives per peer.
    auth: Option<AuthState>,
    tx: UdpSocket,
    /// When to transmit the next Control packet.
    next_tx: Instant,
    /// When the last Control packet was transmitted; a changed transmit interval counts
    /// from here. `None` until the first one.
    last_tx: Option<Instant>,
    /// When the session fails if no packet arrives; `None` until the neighbour is
    /// first heard (detection is not armed before then).
    detect_deadline: Option<Instant>,
    /// The protocols to notify when this session goes down, by consumer.
    subscribers: HashMap<BfdConsumer, mpsc::Sender<IpAddr>>,
    /// The subscribers still owed a Down: their queue was full when the session fell.
    /// The runner retries them every [`DOWN_RETRY`] until the notification lands, so a
    /// transition is never lost to a momentarily busy consumer. A set, so a session
    /// that flaps while a Down is still owed owes it once — bounded by the number of
    /// sessions times consumers, however long a subscriber stays behind.
    pending_down: HashSet<BfdConsumer>,
    /// The Echo function state (RFC 5880 §6.4), `None` unless Echo is enabled and the
    /// peer is IPv4 with a resolvable egress interface.
    echo: Option<EchoState>,
    /// The interface the peer's packets were last found to belong on, and until when that
    /// is taken for granted.
    link_ok: Option<(u32, Instant)>,
    /// Until when packets from any other interface are discarded without looking again.
    link_mismatch: Option<Instant>,
}

/// Why a Control packet addressed to a session was discarded before it was looked at.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Discard {
    /// The TTL / Hop Limit was not 255: it came from beyond the link (RFC 5881 §5).
    Ttl,
    /// It arrived on an interface other than the one the peer is connected to.
    Interface,
}

/// The discarded packets since the engine started, and when they were last logged.
#[derive(Default)]
struct Discards {
    ttl: u64,
    interface: u64,
    last_log: Option<Instant>,
}

impl Discards {
    /// Count one, and log it unless one was logged less than [`DISCARD_LOG_INTERVAL`] ago.
    /// Returns whether it was logged.
    fn note(&mut self, why: Discard, peer: IpAddr, rx: &Received) -> bool {
        match why {
            Discard::Ttl => self.ttl += 1,
            Discard::Interface => self.interface += 1,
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
        };
        warn!(%peer, reason, ttl = ?rx.ttl, ifindex = ?rx.ifindex, discarded_ttl = self.ttl, discarded_interface = self.interface, "BFD packet discarded");
        true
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
            && (1..=u64::from(self.params.detect_mult) + 1).contains(&age)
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
}

/// Run the BFD engine until the daemon shuts down: create a session per registered
/// peer, drive them, and notify subscribers when a session that had come up fails.
pub async fn run(
    cfg: BfdConfig,
    mut register: mpsc::Receiver<BfdCommand>,
    mut queries: mpsc::Receiver<BfdQueryRequest>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    // The shared receive sockets: every peer sends its Control packets to our 3784.
    // Bind both families so one engine serves IPv4 (BGP) and IPv6 (OSPFv3) peers; a
    // family whose bind fails (e.g. IPv6 disabled) is simply not listened on.
    let rx4 = match bind_rx_v4().await {
        Ok(s) => Some(s),
        Err(e) => {
            warn!(error = %e, "BFD could not bind 0.0.0.0:{CONTROL_PORT}");
            None
        }
    };
    let rx6 = match bind_rx_v6() {
        Ok(s) => Some(s),
        Err(e) => {
            warn!(error = %e, "BFD could not bind [::]:{CONTROL_PORT}");
            None
        }
    };
    if rx4.is_none() && rx6.is_none() {
        anyhow::bail!("BFD could not bind any control socket on port {CONTROL_PORT}");
    }
    info!(
        port = CONTROL_PORT,
        ipv4 = rx4.is_some(),
        ipv6 = rx6.is_some(),
        "BFD listening"
    );

    // Sessions are created on registration. Discriminators come from a per-process
    // counter — unique on this system, which is all the single-hop demux (by source
    // address and scope) needs.
    let mut sessions: HashMap<PeerKey, PeerSession> = HashMap::new();
    let mut next_discr: u32 = 1;
    let mut discards = Discards::default();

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

    let mut buf4 = [0u8; 128];
    let mut buf6 = [0u8; 128];
    loop {
        // Wake at the nearest of every session's transmit and detection deadlines.
        let wake = next_wakeup(&sessions);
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
            r = recv_from_opt(&rx4, &mut buf4) => {
                if let Some(rx) = r {
                    on_datagram(&mut sessions, &mut discards, &buf4[..rx.len], &rx, arrives_on_link);
                }
            }
            r = recv_from_opt(&rx6, &mut buf6) => {
                if let Some(rx) = r {
                    on_datagram(&mut sessions, &mut discards, &buf6[..rx.len], &rx, arrives_on_link);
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
                handle_command(&mut sessions, &mut next_discr, cfg.session, cfg.auth.as_ref(), cfg.echo, cmd).await;
            }
            Some(req) = queries.recv() => {
                let resp = match req.query {
                    BfdQuery::Sessions => {
                        render_bfd_sessions(&snapshot(&sessions)) + &render_discards(&discards)
                    }
                };
                let _ = req.respond.send(resp);
            }
        }

        // Forget the subscriptions of engine generations that have ended, then service
        // every session: fire detection timeouts, then due transmits.
        retire_gone_subscribers(&mut sessions);
        service(&mut sessions);
        // Then the Echo function: transmit due Echo packets and fail any session whose
        // looped-back Echo stopped returning.
        service_echo(&mut sessions, &echo_sock, &echo_sock6).await;
    }
}

/// Receive on an optional socket, or block forever if it is not bound — so a missing
/// address family simply never fires its `select!` branch.
async fn recv_from_opt(sock: &Option<UdpSocket>, buf: &mut [u8]) -> Option<Received> {
    match sock {
        Some(s) => bfd_rx::recv(s, buf).await.ok(),
        None => std::future::pending().await,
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
fn on_echo_receive(sessions: &mut HashMap<PeerKey, PeerSession>, pkt: &[u8], ifindex: u32) {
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
    sessions: &mut HashMap<PeerKey, PeerSession>,
    echo_sock: &Option<EchoSock>,
    echo_sock6: &Option<EchoSock>,
) {
    if echo_sock.is_none() && echo_sock6.is_none() {
        return;
    }
    let now = Instant::now();
    for s in sessions.values_mut() {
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
                    notify_down(s);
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
        let sock = match peer {
            IpAddr::V4(_) => echo_sock.as_ref(),
            IpAddr::V6(_) => echo_sock6.as_ref(),
        };
        let Some(sock) = sock else { continue };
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

/// The session key for a received datagram: its source address, plus the receiving
/// interface index as the scope for an IPv6 link-local source (the kernel fills
/// `sin6_scope_id`), `0` otherwise.
fn key_of(src: SocketAddr) -> PeerKey {
    match src {
        SocketAddr::V4(a) => (IpAddr::V4(*a.ip()), 0),
        SocketAddr::V6(a) => {
            // `fe80::/10` is link-local: only then does the scope (interface index)
            // distinguish it. `Ipv6Addr::is_unicast_link_local` is still unstable, so
            // test the prefix by hand.
            let o = a.ip().octets();
            let link_local = o[0] == 0xfe && (o[1] & 0xc0) == 0x80;
            let scope = if link_local { a.scope_id() } else { 0 };
            (IpAddr::V6(*a.ip()), scope)
        }
    }
}

/// Apply a registration command: create or extend a session on Register, shrink or
/// remove it on Deregister.
async fn handle_command(
    sessions: &mut HashMap<PeerKey, PeerSession>,
    next_discr: &mut u32,
    session_cfg: SessionConfig,
    auth_cfg: Option<&AuthConfig>,
    echo_cfg: Option<EchoParams>,
    cmd: BfdCommand,
) {
    match cmd {
        BfdCommand::Register {
            peer,
            scope_id,
            consumer,
            notify,
            auth,
        } => {
            let key = (peer, scope_id);
            if let Some(s) = sessions.get_mut(&key) {
                s.subscribers.insert(consumer, notify);
                debug!(%peer, ?consumer, "BFD subscription added to existing session");
                return;
            }
            // A per-session key wins over the global `[bfd]` default.
            let effective_auth = auth.or_else(|| auth_cfg.cloned());
            let tx = match build_tx_socket(peer, scope_id).await {
                Ok(s) => s,
                Err(e) => {
                    warn!(%peer, error = %e, "BFD could not open transmit socket; not tracking");
                    return;
                }
            };
            let discr = *next_discr;
            *next_discr += 1;
            let mut subscribers = HashMap::new();
            subscribers.insert(consumer, notify);
            // Set up Echo (RFC 5880 §6.4) for a peer (v4 or v6) with a resolvable egress
            // interface; the neighbour MAC is resolved lazily once Echo starts.
            let echo = echo_cfg.and_then(|params| {
                let (ifindex, ifname, our_ip) = match peer {
                    IpAddr::V4(v4) => {
                        let e = bfd_echo::egress_for(v4)?;
                        (e.ifindex, e.ifname, IpAddr::V4(e.our_ip))
                    }
                    IpAddr::V6(v6) => {
                        let e = bfd_echo::egress_for_v6(v6, scope_id)?;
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
            });
            info!(%peer, ?consumer, auth = effective_auth.is_some(), echo = echo.is_some(), "BFD session started");
            sessions.insert(
                key,
                PeerSession {
                    peer,
                    sess: Session::new(discr, session_cfg),
                    auth: effective_auth.map(|a| a.new_state(session_cfg.detect_mult)),
                    tx,
                    next_tx: Instant::now(), // begin the handshake immediately
                    last_tx: None,
                    detect_deadline: None,
                    subscribers,
                    pending_down: HashSet::new(),
                    echo,
                    link_ok: None,
                    link_mismatch: None,
                },
            );
        }
        BfdCommand::Deregister {
            peer,
            scope_id,
            consumer,
        } => {
            let key = (peer, scope_id);
            if let Some(s) = sessions.get_mut(&key) {
                s.subscribers.remove(&consumer);
                s.pending_down.remove(&consumer);
                if s.subscribers.is_empty() {
                    sessions.remove(&key);
                    info!(%peer, "BFD session torn down (no subscribers)");
                }
            }
        }
    }
}

/// Bind the shared IPv4 receive socket on `0.0.0.0:3784`, reporting each packet's TTL
/// and interface.
async fn bind_rx_v4() -> Result<UdpSocket> {
    let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, CONTROL_PORT)).await?;
    bfd_rx::request_metadata_v4(sock.as_raw_fd())?;
    Ok(sock)
}

/// Bind the shared IPv6 receive socket on `[::]:3784` with `IPV6_V6ONLY`, so it can
/// coexist with the IPv4 socket already bound to the same port. Hand-built because
/// the option must be set before `bind`.
fn bind_rx_v6() -> Result<UdpSocket> {
    // SAFETY: a UDP socket; the fd is taken into ownership immediately below.
    let fd = unsafe {
        libc::socket(
            libc::AF_INET6,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error()).context("socket(AF_INET6, DGRAM)");
    }
    // SAFETY: `fd` was just returned by socket() and is owned by nobody else.
    let std_sock = unsafe { std::net::UdpSocket::from_raw_fd(fd) };
    setsockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 1).context("IPV6_V6ONLY")?;
    bfd_rx::request_metadata_v6(fd)?;
    // SAFETY: a zeroed sockaddr_in6 is a valid "any address" once family/port are set.
    let mut sa: libc::sockaddr_in6 = unsafe { mem::zeroed() };
    sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
    sa.sin6_port = CONTROL_PORT.to_be();
    // SAFETY: `sa` is a valid sockaddr_in6 of the declared length for the call.
    let rc = unsafe {
        libc::bind(
            fd,
            &sa as *const _ as *const libc::sockaddr,
            mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error()).context("bind [::]:3784");
    }
    UdpSocket::from_std(std_sock).context("registering v6 control socket with tokio")
}

/// Open a connected transmit socket for `peer`: an ephemeral local port (RFC 5881
/// §4 requires the source port be ephemeral) connected to the peer's 3784, sending
/// with TTL / hop limit 255. For an IPv6 link-local peer the `scope_id` (interface
/// index) pins the source interface.
async fn build_tx_socket(peer: IpAddr, scope_id: u32) -> Result<UdpSocket> {
    match peer {
        IpAddr::V4(v4) => {
            let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
                .await
                .context("binding tx socket")?;
            sock.set_ttl(SINGLE_HOP_TTL).context("setting TTL 255")?;
            sock.connect((v4, CONTROL_PORT))
                .await
                .context("connecting tx socket")?;
            Ok(sock)
        }
        IpAddr::V6(v6) => {
            let sock = UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0))
                .await
                .context("binding v6 tx socket")?;
            setsockopt_int(
                sock.as_raw_fd(),
                libc::IPPROTO_IPV6,
                libc::IPV6_UNICAST_HOPS,
                SINGLE_HOP_TTL as i32,
            )
            .context("setting IPV6_UNICAST_HOPS 255")?;
            let dst = SocketAddrV6::new(v6, CONTROL_PORT, 0, scope_id);
            sock.connect(dst).await.context("connecting v6 tx socket")?;
            Ok(sock)
        }
    }
}

/// Drop the subscriptions of protocol engine generations that have ended — each
/// generation registers its peers with a down channel of its own, which closes when the
/// generation's task ends — and tear down every session nobody subscribes to any more.
/// A configuration reload replaces an engine generation without deregistering its peers
/// one by one; the replacement re-registers the peers it still has (replacing the old
/// subscription), and this retires the rest, so a replaced generation's sessions neither
/// run on forever nor swallow a Down the running generation needs.
fn retire_gone_subscribers(sessions: &mut HashMap<PeerKey, PeerSession>) {
    sessions.retain(|_, s| {
        s.subscribers.retain(|_, notify| !notify.is_closed());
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

    /// The running engine's task, for the graceful-shutdown wait.
    pub fn take_join(&self) -> Option<tokio::task::JoinHandle<()>> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.join.take()
    }
}

/// Notify every subscriber that `peer`'s session has gone down. The runner must never
/// block on a consumer, so delivery is `try_send`; a subscriber whose queue is full is
/// remembered in `pending_down` and retried by [`service`] until it takes the Down.
fn notify_down(s: &mut PeerSession) {
    s.pending_down.extend(s.subscribers.keys().copied());
    deliver_pending_down(s);
}

/// Hand every owed Down to its subscriber. One that is still full stays owed; one that
/// is gone (closed channel, or deregistered meanwhile) no longer needs telling.
fn deliver_pending_down(s: &mut PeerSession) {
    let peer = s.peer;
    let subscribers = &s.subscribers;
    s.pending_down.retain(|consumer| {
        let Some(tx) = subscribers.get(consumer) else {
            return false;
        };
        match tx.try_send(peer) {
            Ok(()) => false,
            Err(mpsc::error::TrySendError::Full(_)) => {
                debug!(%peer, ?consumer, "BFD Down deferred: subscriber queue full");
                true
            }
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        }
    });
}

/// Whether a packet from `peer` belongs on interface `ifindex`, by the addresses
/// configured now. Unknown counts as no: the packet is discarded.
fn arrives_on_link(peer: IpAddr, ifindex: u32) -> bool {
    match bfd_rx::link_addrs() {
        Ok(addrs) => bfd_rx::arrives_on_link(&addrs, peer, ifindex),
        Err(e) => {
            debug!(error = %e, "BFD could not list the interface addresses");
            false
        }
    }
}

/// The single-hop checks on a packet for session `s` (RFC 5881 §5, §9), before anything
/// in it is looked at. They apply to authenticated sessions as well, where the RFC leaves
/// the choice: every sender has to use 255, so the check costs no interoperability, and it
/// spares the digest of a packet from beyond the link. `on_link` tells whether the peer
/// belongs on an interface.
fn admit(
    s: &mut PeerSession,
    key: PeerKey,
    rx: &Received,
    on_link: impl Fn(IpAddr, u32) -> bool,
) -> Result<(), Discard> {
    if rx.ttl.map(u32::from) != Some(SINGLE_HOP_TTL) {
        return Err(Discard::Ttl);
    }
    let Some(ifindex) = rx.ifindex else {
        return Err(Discard::Interface);
    };
    // A link-local peer's session is keyed by the receiving interface already.
    if key.1 != 0 {
        return Ok(());
    }
    let now = Instant::now();
    if s.link_ok
        .is_some_and(|(i, until)| i == ifindex && now < until)
    {
        return Ok(());
    }
    if s.link_mismatch.is_some_and(|until| now < until) {
        return Err(Discard::Interface);
    }
    if on_link(s.peer, ifindex) {
        s.link_ok = Some((ifindex, now + LINK_OK_TTL));
        Ok(())
    } else {
        s.link_mismatch = Some(now + LINK_MISMATCH_TTL);
        Err(Discard::Interface)
    }
}

/// Handle a datagram as it came off a receive socket: find its session, apply the
/// [single-hop checks](admit), and hand what passes to [`on_receive`].
fn on_datagram(
    sessions: &mut HashMap<PeerKey, PeerSession>,
    discards: &mut Discards,
    buf: &[u8],
    rx: &Received,
    on_link: impl Fn(IpAddr, u32) -> bool,
) {
    let key = key_of(rx.src);
    let Some(s) = sessions.get_mut(&key) else {
        return;
    };
    match admit(s, key, rx, on_link) {
        Ok(()) => on_receive(sessions, buf, key),
        Err(why) => {
            discards.note(why, key.0, rx);
        }
    }
}

/// Handle a received datagram: decode it, demultiplex by `(source, scope)` to the
/// matching session, fold it into the FSM, and (re)arm that session's detection
/// timer. A transition out of Up to Down notifies the subscribers, unless the neighbour
/// is administratively down: that says nothing about the path, and every subscriber has
/// a liveness mechanism of its own (RFC 5882 §3.2, §4.2).
fn on_receive(sessions: &mut HashMap<PeerKey, PeerSession>, buf: &[u8], key: PeerKey) {
    let Some(s) = sessions.get_mut(&key) else {
        return;
    };
    let Some(pkt) = ControlPacket::decode(buf) else {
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
            notify_down(s);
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
    let dt = s.sess.detection_time_us();
    s.detect_deadline = Some(Instant::now() + Duration::from_micros(dt));
}

/// Fire any elapsed detection timeout, then send any due Control packet, for every
/// session. A detection timeout on a session that had been up notifies subscribers;
/// a Down a subscriber could not take earlier is retried first.
fn service(sessions: &mut HashMap<PeerKey, PeerSession>) {
    let now = Instant::now();
    for s in sessions.values_mut() {
        if !s.pending_down.is_empty() {
            deliver_pending_down(s);
        }
        if let Some(d) = s.detect_deadline {
            if now >= d {
                s.detect_deadline = None; // disarm until the neighbour is heard again
                if let Some(t) = s.sess.on_detect_timeout() {
                    warn!(peer = %s.peer, "BFD detection time expired; session down");
                    s.next_tx = now; // announce the Down state immediately
                    if t.from == State::Up {
                        notify_down(s);
                    }
                }
            }
        }
        if now >= s.next_tx {
            let mand = s.sess.build_control().encode();
            // Append the Authentication Section (and set the A bit) when configured;
            // otherwise the bare 24-octet mandatory packet goes on the wire.
            match &mut s.auth {
                Some(st) => {
                    let _ = s.tx.try_send(&st.append(&mand));
                }
                None => {
                    let _ = s.tx.try_send(&mand);
                }
            }
            let iv = s.sess.transmit_interval_us();
            s.last_tx = Some(now);
            s.next_tx = now + Duration::from_micros(iv);
        }
    }
}

/// The earliest deadline across all sessions (transmit or detection), or `None`
/// when there are no sessions (the runner then idles until a registration).
fn next_wakeup(sessions: &HashMap<PeerKey, PeerSession>) -> Option<Instant> {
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
fn snapshot(sessions: &HashMap<PeerKey, PeerSession>) -> Vec<SessionInfo> {
    let mut out: Vec<SessionInfo> = sessions
        .values()
        .map(|s| SessionInfo {
            peer: s.peer,
            state: s.sess.state(),
            local_discr: s.sess.local_discr(),
            remote_discr: s.sess.remote_discr(),
            tx_ms: s.sess.transmit_interval_us() / 1000,
            detect_ms: s.sess.detection_time_us() / 1000,
            diag: s.sess.local_diag(),
            echo: s.echo.is_some(),
        })
        .collect();
    out.sort_by_key(|a| a.peer);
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
        "{:<28} {:<10} {:>11} {:>12} {:>8} {:>8} {:<22} {:<5}",
        "peer", "state", "local-discr", "remote-discr", "tx", "detect", "diag", "echo"
    );
    for r in rows {
        let _ = writeln!(
            out,
            "{:<28} {:<10} {:>11} {:>12} {:>6}ms {:>6}ms {:<22} {:<5}",
            r.peer.to_string(),
            r.state.label(),
            r.local_discr,
            r.remote_discr,
            r.tx_ms,
            r.detect_ms,
            diag_label(r.diag),
            if r.echo { "yes" } else { "no" },
        );
    }
    out
}

/// The line `show bfd` ends with once packets were discarded; empty until then.
fn render_discards(d: &Discards) -> String {
    if d.ttl == 0 && d.interface == 0 {
        return String::new();
    }
    format!(
        "discarded packets: {} with a TTL other than 255, {} on another interface\n",
        d.ttl, d.interface
    )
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
        }];
        let out = render_bfd_sessions(&rows);
        assert!(out.contains("10.0.0.2"));
        assert!(out.contains("Up"));
        assert!(out.contains("900ms"));
        assert!(out.contains("echo-failed"));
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
        }];
        let out = render_bfd_sessions(&rows);
        assert!(out.contains("fe80::1"));
        assert!(out.contains("600ms"));
    }

    #[test]
    fn keys_distinguish_family_and_scope() {
        let v4: SocketAddr = "10.0.0.2:3784".parse().unwrap();
        assert_eq!(key_of(v4), (IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 0));
        // A link-local source carries its receiving interface as the scope.
        let v6 = SocketAddr::V6(SocketAddrV6::new("fe80::1".parse().unwrap(), 3784, 0, 7));
        assert_eq!(key_of(v6), (IpAddr::V6("fe80::1".parse().unwrap()), 7));
        // A global IPv6 source is unscoped.
        let g = SocketAddr::V6(SocketAddrV6::new(
            "2001:db8::1".parse().unwrap(),
            3784,
            0,
            7,
        ));
        assert_eq!(key_of(g), (IpAddr::V6("2001:db8::1".parse().unwrap()), 0));
    }

    /// A fresh session for `peer` with a single BGP subscriber reporting to `notify`.
    async fn session_for(peer: IpAddr, discr: u32, notify: mpsc::Sender<IpAddr>) -> PeerSession {
        let cfg = SessionConfig {
            desired_min_tx_us: 300_000,
            required_min_rx_us: 300_000,
            detect_mult: 3,
        };
        let mut subscribers = HashMap::new();
        subscribers.insert(BfdConsumer::Bgp, notify);
        PeerSession {
            peer,
            sess: Session::new(discr, cfg),
            auth: None,
            tx: UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap(),
            next_tx: Instant::now() + Duration::from_secs(3600),
            last_tx: None,
            detect_deadline: None,
            subscribers,
            pending_down: HashSet::new(),
            echo: None,
            link_ok: None,
            link_mismatch: None,
        }
    }

    /// Bring the session keyed `key` Up: the neighbour reports Init, which takes a
    /// Down session straight to Up (RFC 5880 §6.8.6).
    fn bring_up(sessions: &mut HashMap<PeerKey, PeerSession>, key: PeerKey) {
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
    fn expire(sessions: &mut HashMap<PeerKey, PeerSession>, key: PeerKey) {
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
        let session_cfg = SessionConfig {
            desired_min_tx_us: 300_000,
            required_min_rx_us: 300_000,
            detect_mult: 3,
        };
        let mut sessions = HashMap::new();
        let mut discr = 1;
        // One engine generation: registers `peers` with its own down channel.
        async fn generation(
            sessions: &mut HashMap<PeerKey, PeerSession>,
            next_discr: &mut u32,
            session_cfg: SessionConfig,
            peers: &[IpAddr],
        ) -> mpsc::Receiver<IpAddr> {
            let (notify, down) = mpsc::channel(4);
            for &peer in peers {
                let register = BfdCommand::Register {
                    peer,
                    scope_id: 0,
                    consumer: BfdConsumer::Ospf,
                    notify: notify.clone(),
                    auth: None,
                };
                handle_command(sessions, next_discr, session_cfg, None, None, register).await;
            }
            down
        }
        let startup = generation(&mut sessions, &mut discr, session_cfg, &[kept, dropped]).await;
        // Reloads: each replaces the running generation, which then ends.
        let mut running = startup;
        for _ in 0..3 {
            let next = generation(&mut sessions, &mut discr, session_cfg, &[kept]).await;
            drop(running);
            running = next;
            retire_gone_subscribers(&mut sessions);
            let tracked: Vec<_> = sessions.keys().copied().collect();
            assert_eq!(tracked, [(kept, 0)], "only the running generation's peer");
            assert_eq!(sessions[&(kept, 0)].subscribers.len(), 1);
        }
        let key = (kept, 0);
        bring_up(&mut sessions, key);
        expire(&mut sessions, key);
        service(&mut sessions);
        let down = running.try_recv().ok();
        assert_eq!(down, Some(kept), "the Down reaches the running generation");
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
        notify.try_send(filler).unwrap(); // the subscriber is behind: its queue is full
        let key = (peer, 0);
        let mut sessions = HashMap::new();
        sessions.insert(key, session_for(peer, 1, notify).await);
        bring_up(&mut sessions, key);

        expire(&mut sessions, key);
        service(&mut sessions);
        assert_eq!(sessions[&key].sess.state(), State::Down);

        // The subscriber catches up; the runner's next pass hands it the Down.
        assert_eq!(rx.try_recv().ok(), Some(filler));
        service(&mut sessions);
        assert_eq!(rx.try_recv().ok(), Some(peer));
    }

    #[tokio::test]
    async fn an_owed_down_is_delivered_once_and_other_sessions_keep_running() {
        // A blocked subscriber on one session must not hold up another session's
        // Down, and a session that flaps while its Down is still owed owes it once.
        let stuck = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let free = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3));
        let filler = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 99));
        let (stuck_tx, mut stuck_rx) = mpsc::channel(1);
        stuck_tx.try_send(filler).unwrap();
        let (free_tx, mut free_rx) = mpsc::channel(1);
        let mut sessions = HashMap::new();
        sessions.insert((stuck, 0), session_for(stuck, 1, stuck_tx).await);
        sessions.insert((free, 0), session_for(free, 2, free_tx).await);
        bring_up(&mut sessions, (stuck, 0));
        bring_up(&mut sessions, (free, 0));

        expire(&mut sessions, (stuck, 0));
        expire(&mut sessions, (free, 0));
        service(&mut sessions);
        assert_eq!(free_rx.try_recv().ok(), Some(free));

        // The stuck peer comes back and fails again before its subscriber drained.
        bring_up(&mut sessions, (stuck, 0));
        expire(&mut sessions, (stuck, 0));
        service(&mut sessions);
        assert_eq!(sessions[&(stuck, 0)].sess.state(), State::Down);

        assert_eq!(stuck_rx.try_recv().ok(), Some(filler));
        service(&mut sessions);
        assert_eq!(stuck_rx.try_recv().ok(), Some(stuck));
        service(&mut sessions);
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
        sock: std::net::UdpSocket,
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
        let key = (addr, 0);
        let sock = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        sock.set_nonblocking(true).unwrap();
        let (notify, mut down) = mpsc::channel(64);
        let mut session = session_for(addr, discr, notify).await;
        session
            .tx
            .connect(sock.local_addr().unwrap())
            .await
            .unwrap();
        // Let the reactor see the socket, or the first `try_send` would be refused.
        session.tx.writable().await.unwrap();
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
        service(&mut sessions);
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
                    service(&mut sessions);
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
            service(&mut sessions);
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
        let key = (peer, 0);
        let (notify, _rx) = mpsc::channel(1);
        let mut sessions = HashMap::from([(key, session_for(peer, 16, notify).await)]);
        // Discriminator 16 has a jitter factor of 75 %.
        on_receive(
            &mut sessions,
            &peer_packet(State::Init, false, 16, 1000),
            key,
        );
        let sent = Instant::now();
        service(&mut sessions);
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
        let key = (peer, 0);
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
        let key = (peer, 0);
        let (notify, _rx) = mpsc::channel(1);
        let mut sessions = HashMap::from([(key, session_for(peer, 1, notify).await)]);
        on_receive(
            &mut sessions,
            &peer_packet(State::AdminDown, false, 0, 300),
            key,
        );
        assert_eq!(sessions[&key].sess.state(), State::Down);
        tokio::time::advance(Duration::from_secs(2)).await;
        service(&mut sessions);
        assert_eq!(sessions[&key].sess.remote_discr(), 0, "§6.8.1");
        assert!(next_wakeup(&sessions).unwrap() > Instant::now());
    }

    /// RFC 5882 §4.2: the far end taking BFD administratively down says nothing about
    /// the path, so the routing protocols are not told to drop the neighbour.
    #[tokio::test]
    async fn a_neighbour_going_admin_down_is_not_reported_as_a_failure() {
        let peer = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let key = (peer, 0);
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
        assert_eq!(rx.try_recv().ok(), Some(peer));
    }

    const LINK: u32 = 7;

    fn arrival(src: &str, ttl: Option<u8>, ifindex: Option<u32>) -> Received {
        Received {
            len: 24,
            src: src.parse().unwrap(),
            ttl,
            ifindex,
        }
    }

    /// Feed a session that is Up a forged Down as it arrives in `rx`; returns the state
    /// after it, whether the Detection Time was extended, and the two discard counts.
    async fn forge_down(rx: Received, auth: Option<AuthState>) -> (State, bool, (u64, u64)) {
        let key = key_of(rx.src);
        let (notify, mut down) = mpsc::channel(4);
        let mut session = session_for(key.0, 1, notify).await;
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
        on_datagram(&mut sessions, &mut discards, &pkt, &rx, |_, i| i == LINK);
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

    /// A mismatch is looked up once a second however many packets arrive, and does not
    /// shut out the peer's own packets on the right interface.
    #[tokio::test(start_paused = true)]
    async fn forged_packets_on_another_interface_do_not_force_lookups() {
        let peer = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let key = (peer, 0);
        let (notify, _rx) = mpsc::channel(1);
        let mut s = session_for(peer, 1, notify).await;
        let lookups = std::cell::Cell::new(0);
        let on_link = |_: IpAddr, i: u32| {
            lookups.set(lookups.get() + 1);
            i == LINK
        };
        let good = arrival("10.0.0.2:49152", Some(255), Some(LINK));
        let bad = arrival("10.0.0.2:49152", Some(255), Some(LINK + 1));
        for _ in 0..50 {
            assert_eq!(admit(&mut s, key, &good, on_link), Ok(()));
            assert_eq!(admit(&mut s, key, &bad, on_link), Err(Discard::Interface));
        }
        assert_eq!(lookups.get(), 2);
        // Both answers expire, so an address that moves is followed.
        tokio::time::advance(LINK_OK_TTL).await;
        assert_eq!(admit(&mut s, key, &good, on_link), Ok(()));
        assert_eq!(admit(&mut s, key, &bad, on_link), Err(Discard::Interface));
        assert_eq!(lookups.get(), 4);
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
    /// neighbour's own Echo can carry our discriminator (both sides number from 1).
    #[tokio::test]
    async fn only_our_own_returned_echo_keeps_the_echo_function_alive() {
        let ours = Ipv4Addr::new(10, 0, 0, 1);
        let peer = Ipv4Addr::new(10, 0, 0, 2);
        let key = (IpAddr::V4(peer), 0);
        let returned = |from: Ipv4Addr, discr: u32, seq: u64, ttl: u8, ifindex: u32| {
            let mut pkt = bfd_echo::build_echo(from, discr, seq);
            pkt[8] = ttl; // the checksum is the kernel's business, not the parser's
            (pkt, ifindex)
        };
        let next = 1000;
        let cases = [
            (returned(ours, 1, next - 1, 254, LINK), true, "ours, looped"),
            (
                returned(ours, 1, next - 1, 255, LINK),
                true,
                "not decremented",
            ),
            (
                returned(ours, 1, next - 4, 254, LINK),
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
            (returned(ours, 1, next - 5, 254, LINK), false, "long gone"),
        ];
        for ((pkt, ifindex), counts, what) in cases {
            let (notify, _rx) = mpsc::channel(1);
            let mut s = session_for(key.0, 1, notify).await;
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
        notify.try_send(peer).unwrap();
        let key = (peer, 0);
        let mut sessions = HashMap::new();
        sessions.insert(key, session_for(peer, 1, notify).await);
        bring_up(&mut sessions, key);
        expire(&mut sessions, key);
        service(&mut sessions);
        assert!(sessions[&key].pending_down.contains(&BfdConsumer::Bgp));

        // The retry, not the (slow, pre-Up) transmit interval, sets the next wake-up.
        let wake = next_wakeup(&sessions).unwrap();
        assert!(wake <= Instant::now() + DOWN_RETRY);

        // A consumer that deregisters is no longer owed anything.
        let s = sessions.get_mut(&key).unwrap();
        s.subscribers.remove(&BfdConsumer::Bgp);
        deliver_pending_down(s);
        assert!(s.pending_down.is_empty());
    }
}

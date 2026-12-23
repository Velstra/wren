//! # The BFD socket runner (RFC 5880 / RFC 5881)
//!
//! The async transport and timer driver that turns the pure [`wren_bfd::Session`]
//! state machines into live BFD speakers. The protocol *decisions* live in
//! `wren-bfd` (the Control-packet codec and the §6.8.6 FSM); this module does only
//! the I/O and timekeeping the FSM can't:
//!
//! * binds the shared receive sockets on the BFD Control port **3784** — one for
//!   IPv4 (`0.0.0.0`) and one for IPv6 (`[::]`, `IPV6_V6ONLY` so the two coexist) —
//!   and, per peer, a connected transmit socket sending with TTL / hop limit 255
//!   (the GTSM check single-hop BFD uses, RFC 5881 §5);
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
use std::collections::HashMap;
use std::fmt::Write as _;
use std::hash::{BuildHasher, Hasher};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::{io, mem, net};

use anyhow::{Context, Result};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::{sleep_until, Duration, Instant};
use tracing::{debug, info, warn};

use wren_bfd::{AuthConfig, AuthState, ControlPacket, Diag, Session, SessionConfig, State};

use crate::bfd_echo::{self, EchoSock, ECHO_PORT};
use crate::sockopt::setsockopt_int;

/// The well-known UDP port for single-hop BFD Control packets (RFC 5881 §4).
const CONTROL_PORT: u16 = 3784;

/// The IP TTL / IPv6 hop limit single-hop BFD transmits with, so the receiver can
/// apply the GTSM check that the neighbour is exactly one hop away (RFC 5881 §5).
const SINGLE_HOP_TTL: u32 = 255;

/// How long a transmit socket is kept while its session is not Up. Just below the time
/// between two packets then, 750 to 1000 ms, so that an answer sent in between does not open
/// another one.
const REOPEN_AFTER: Duration = Duration::from_millis(700);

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
    /// Until when the neighbour's last sequence number counts, see
    /// [`AuthState::forget_sequence`].
    auth_seq_until: Option<Instant>,
    /// `None` until the peer can be reached, see [`open_transmit`].
    tx: Option<net::UdpSocket>,
    /// When `tx` was opened last, or was tried to be.
    tx_opened: Option<Instant>,
    /// The source port, the same for every `tx` of the session (RFC 5881 §4). 0 before the first.
    tx_port: u16,
    /// Whether the last attempt to open `tx` failed, to log it only once.
    tx_failed: bool,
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
    /// The Echo function state (RFC 5880 §6.4), `None` unless Echo is enabled and the
    /// peer has a resolvable egress interface.
    echo: Option<EchoState>,
    /// The Echo timing if Echo is enabled.
    echo_params: Option<EchoParams>,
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
    /// The next Echo sequence number to send.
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
    let rx4 = match UdpSocket::bind((Ipv4Addr::UNSPECIFIED, CONTROL_PORT)).await {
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
                if let Some((n, src)) = r {
                    on_receive(&mut sessions, &buf4[..n], key_of(src));
                }
            }
            r = recv_from_opt(&rx6, &mut buf6) => {
                if let Some((n, src)) = r {
                    on_receive(&mut sessions, &buf6[..n], key_of(src));
                }
            }
            r = echo_recv_opt(&echo_sock) => {
                if let Some(pkt) = r {
                    on_echo_receive(&mut sessions, &pkt);
                }
            }
            r = echo_recv_opt(&echo_sock6) => {
                if let Some(pkt) = r {
                    on_echo_receive(&mut sessions, &pkt);
                }
            }
            () = &mut timer => {}
            Some(cmd) = register.recv() => {
                handle_command(&mut sessions, &mut next_discr, cfg.session, cfg.auth.as_ref(), cfg.echo, cmd);
            }
            Some(req) = queries.recv() => {
                let resp = match req.query {
                    BfdQuery::Sessions => render_bfd_sessions(&snapshot(&sessions)),
                };
                let _ = req.respond.send(resp);
            }
        }

        // Service every session: fire detection timeouts, then due transmits.
        service(&mut sessions);
        // Then the Echo function: transmit due Echo packets and fail any session whose
        // looped-back Echo stopped returning.
        service_echo(&mut sessions, &echo_sock, &echo_sock6).await;
    }
}

/// Receive on an optional socket, or block forever if it is not bound — so a missing
/// address family simply never fires its `select!` branch.
async fn recv_from_opt(sock: &Option<UdpSocket>, buf: &mut [u8]) -> Option<(usize, SocketAddr)> {
    match sock {
        Some(s) => s.recv_from(buf).await.ok(),
        None => std::future::pending().await,
    }
}

/// Receive a looped-back Echo packet, or block forever when Echo is not enabled (so
/// its `select!` branch simply never fires).
async fn echo_recv_opt(sock: &Option<EchoSock>) -> Option<Vec<u8>> {
    match sock {
        Some(s) => s.recv().await.ok(),
        None => std::future::pending().await,
    }
}

/// Fold a looped-back Echo packet into the session that sent it: match it to the
/// session by the local discriminator carried in the payload and (re)arm its Echo
/// detection by recording the receipt time.
fn on_echo_receive(sessions: &mut HashMap<PeerKey, PeerSession>, pkt: &[u8]) {
    let Some((discr, _seq)) = bfd_echo::parse_echo(pkt) else {
        return;
    };
    for s in sessions.values_mut() {
        if s.sess.local_discr() == discr {
            if let Some(echo) = s.echo.as_mut() {
                echo.last_rx = Some(Instant::now());
                debug!(peer = %s.peer, discr, "BFD Echo returned");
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
fn handle_command(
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
            let discr = *next_discr;
            *next_discr += 1;
            let mut subscribers = HashMap::new();
            subscribers.insert(consumer, notify);
            info!(%peer, ?consumer, auth = effective_auth.is_some(), echo = echo_cfg.is_some(), "BFD session started");
            sessions.insert(
                key,
                PeerSession {
                    peer,
                    sess: Session::new(discr, session_cfg),
                    auth: effective_auth.map(|a| auth_state(&a, session_cfg.detect_mult)),
                    auth_seq_until: None,
                    tx: None,
                    tx_opened: None,
                    tx_port: 0,
                    tx_failed: false,
                    next_tx: Instant::now(), // begin the handshake immediately
                    last_tx: None,
                    detect_deadline: None,
                    subscribers,
                    echo: None,
                    echo_params: echo_cfg,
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
                if s.subscribers.is_empty() {
                    sessions.remove(&key);
                    info!(%peer, "BFD session torn down (no subscribers)");
                }
            }
        }
    }
}

/// The authentication state of a new session. Its sequence numbers start at a random one, or
/// packets recorded before a restart would fit again after it.
fn auth_state(auth: &AuthConfig, detect_mult: u8) -> AuthState {
    let start = match wren_ha::random::<4>() {
        Ok(bytes) => u32::from_ne_bytes(bytes),
        // Seeded by the system as well, if at another time.
        Err(_) => RandomState::new().build_hasher().finish() as u32,
    };
    auth.new_state(detect_mult).starting_at(start)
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
/// index) pins the source interface. `port` is the source port of the session if it has one;
/// another is taken should it be in use by now.
fn build_tx_socket(peer: IpAddr, scope_id: u32, port: u16) -> Result<net::UdpSocket> {
    let bind =
        |any: IpAddr| net::UdpSocket::bind((any, port)).or_else(|_| net::UdpSocket::bind((any, 0)));
    let sock = match peer {
        IpAddr::V4(v4) => {
            let sock = bind(Ipv4Addr::UNSPECIFIED.into()).context("binding tx socket")?;
            sock.set_ttl(SINGLE_HOP_TTL).context("setting TTL 255")?;
            sock.connect((v4, CONTROL_PORT))
                .context("connecting tx socket")?;
            sock
        }
        IpAddr::V6(v6) => {
            let sock = bind(Ipv6Addr::UNSPECIFIED.into()).context("binding v6 tx socket")?;
            setsockopt_int(
                sock.as_raw_fd(),
                libc::IPPROTO_IPV6,
                libc::IPV6_UNICAST_HOPS,
                SINGLE_HOP_TTL as i32,
            )
            .context("setting IPV6_UNICAST_HOPS 255")?;
            let dst = SocketAddrV6::new(v6, CONTROL_PORT, 0, scope_id);
            sock.connect(dst).context("connecting v6 tx socket")?;
            sock
        }
    };
    sock.set_nonblocking(true)
        .context("making the tx socket non-blocking")?;
    Ok(sock)
}

/// Set up Echo (RFC 5880 §6.4) for a peer with a resolvable egress interface; the neighbour
/// MAC is resolved once Echo starts.
fn echo_state(params: EchoParams, peer: IpAddr, scope_id: u32) -> Option<EchoState> {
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
        seq: 0,
        next_tx: Instant::now(),
        last_rx: None,
        params,
    })
}

/// Open the transmit socket of a session that is not Up, again with every packet. At boot the
/// address or the route to the peer can come after the session, and a default route that is
/// there first gives the socket a source address that the peer does not know.
fn open_transmit(s: &mut PeerSession, scope_id: u32) {
    let now = Instant::now();
    let recent = |t| now.duration_since(t) < REOPEN_AFTER;
    if s.sess.state() == State::Up || s.tx_opened.is_some_and(recent) {
        return;
    }
    s.tx_opened = Some(now);
    // The old one first, or its port is still taken.
    s.tx = None;
    let peer = s.peer;
    match build_tx_socket(peer, scope_id, s.tx_port) {
        Ok(sock) => {
            s.tx_port = sock.local_addr().map_or(0, |a| a.port());
            s.tx = Some(sock);
            s.echo = s.echo_params.and_then(|p| echo_state(p, peer, scope_id));
            if mem::take(&mut s.tx_failed) {
                info!(%peer, "BFD can send to the peer now");
            }
        }
        Err(e) => {
            if !mem::replace(&mut s.tx_failed, true) {
                warn!(%peer, error = %format!("{e:#}"), "BFD cannot send to the peer yet; trying again");
            }
        }
    }
}

/// Notify every subscriber that `peer`'s session has gone down.
fn notify_down(s: &PeerSession) {
    for tx in s.subscribers.values() {
        let _ = tx.try_send(s.peer);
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
            if s.auth_seq_until
                .is_some_and(|until| Instant::now() >= until)
            {
                st.forget_sequence();
            }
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
    let detection_time = Duration::from_micros(s.sess.detection_time_us());
    let now = Instant::now();
    s.detect_deadline = Some(now + detection_time);
    s.auth_seq_until = Some(now + 2 * detection_time);
}

/// Fire any elapsed detection timeout, then send any due Control packet, for every
/// session. A detection timeout on a session that had been up notifies subscribers.
fn service(sessions: &mut HashMap<PeerKey, PeerSession>) {
    let now = Instant::now();
    for (key, s) in sessions.iter_mut() {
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
            open_transmit(s, key.1);
            if let Some(tx) = &s.tx {
                let mand = s.sess.build_control().encode();
                // Append the Authentication Section (and set the A bit) when configured;
                // otherwise the bare 24-octet mandatory packet goes on the wire.
                let _ = match &mut s.auth {
                    Some(st) => tx.send(&st.append(&mand)),
                    None => tx.send(&mand),
                };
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
            auth_seq_until: None,
            tx: Some(net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap()),
            // Kept for good.
            tx_opened: Some(Instant::now() + Duration::from_secs(3600)),
            tx_port: 0,
            tx_failed: false,
            next_tx: Instant::now() + Duration::from_secs(3600),
            last_tx: None,
            detect_deadline: None,
            subscribers,
            echo: None,
            echo_params: None,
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

    /// The far end of a session as FRR's bfdd runs it: Init and Up are answered by the
    /// RFC 5880 §6.8.6 FSM, going Up starts a Poll Sequence that advertises the fast
    /// timers at once, and the periodic transmissions stay at the 1 s rate of a session
    /// that is not Up until the Final arrives.
    struct PollingPeer {
        sock: std::net::UdpSocket,
        state: State,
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

    impl PollingPeer {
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
                        self.polling = true;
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

    /// Run a session against a [`PollingPeer`] on the paused clock for `run_for`, the way
    /// [`run`] drives it, and return the peer and how often the session went down.
    async fn run_against_polling_peer(
        discr: u32,
        jitter: u64,
        run_for: Duration,
    ) -> (PollingPeer, usize, State) {
        let addr = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let key = (addr, 0);
        let sock = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        sock.set_nonblocking(true).unwrap();
        let (notify, mut down) = mpsc::channel(64);
        let mut session = session_for(addr, discr, notify).await;
        let tx = session.tx.as_ref().unwrap();
        tx.connect(sock.local_addr().unwrap()).unwrap();
        session.next_tx = Instant::now();
        let mut sessions = HashMap::from([(key, session)]);
        let mut peer = PollingPeer {
            sock,
            state: State::Down,
            polling: false,
            remote_discr: 0,
            jitter,
            next_tx: Instant::now() + Duration::from_millis(400),
            finals: 0,
            last_heard: None,
            longest_gap: Duration::ZERO,
        };
        let end = Instant::now() + run_for;
        service(&mut sessions);
        loop {
            // Deliver everything in flight before the clock moves.
            loop {
                let answers = peer.receive();
                if answers.is_empty() {
                    break;
                }
                for a in answers {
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
                on_receive(&mut sessions, &pkt, key);
            }
            service(&mut sessions);
        }
        let mut downs = 0;
        while down.try_recv().is_ok() {
            downs += 1;
        }
        (peer, downs, sessions[&key].sess.state())
    }

    /// A peer that advertises its fast timers in a Poll Sequence while it still sends at
    /// 1 s needs the Final before the (already short) Detection Time runs out, whatever
    /// the jitter on either side.
    #[tokio::test(start_paused = true)]
    async fn a_session_stays_up_with_a_peer_that_is_slow_until_its_poll_is_answered() {
        let mut fell = Vec::new();
        let mut late = Vec::new();
        for discr in 1..=16 {
            for jitter in [75, 82, 90, 95, 100] {
                let (peer, downs, state) =
                    run_against_polling_peer(discr, jitter, Duration::from_secs(20)).await;
                if downs > 0 || state != State::Up || peer.finals != 1 {
                    fell.push((discr, jitter));
                }
                // §6.8.3: the faster rate the peer now accepts is used at once.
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

    /// As at boot: there is no way to the peer when it is registered. The session stays, tries
    /// again with its next packet, and keeps its source port from then on.
    #[tokio::test(start_paused = true)]
    async fn a_peer_without_a_way_to_it_is_tried_again() {
        // Without an interface a link-local address cannot be connected to.
        let peer: IpAddr = "fe80::2".parse().unwrap();
        let key = (peer, 0);
        let cfg = SessionConfig {
            desired_min_tx_us: 300_000,
            required_min_rx_us: 300_000,
            detect_mult: 3,
        };
        let (notify, _rx) = mpsc::channel(1);
        let register = BfdCommand::Register {
            peer,
            scope_id: 0,
            consumer: BfdConsumer::Bgp,
            notify,
            auth: None,
        };
        let mut sessions = HashMap::new();
        handle_command(&mut sessions, &mut 1, cfg, None, None, register);
        service(&mut sessions);
        let s = sessions.get_mut(&key).expect("still tracked");
        assert!(s.tx.is_none() && s.tx_failed);
        assert!(s.next_tx > Instant::now(), "no spinning");

        // Now there is one.
        s.peer = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let mut ports = Vec::new();
        for _ in 0..3 {
            tokio::time::advance(Duration::from_secs(1)).await;
            service(&mut sessions);
            let s = &sessions[&key];
            assert!(!s.tx_failed);
            ports.push(s.tx.as_ref().unwrap().local_addr().unwrap().port());
        }
        assert!(ports.iter().all(|p| *p == ports[0]), "{ports:?}");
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
        let key = (IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let (notify, _rx) = mpsc::channel(1);
        let mut session = session_for(key.0, 1, notify).await;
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
}

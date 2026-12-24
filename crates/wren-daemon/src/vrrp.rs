//! # The VRRP runner (RFC 5798) — dual-stack
//!
//! Drives one or more virtual routers ([`wren_vrrp`]) over the wire: a raw
//! `IPPROTO_VRRP` (112) socket per interface — IPv4 to `224.0.0.18` or IPv6 to
//! `ff02::12`, TTL/hop-limit 255 — sends and receives advertisements, and turns
//! the state machine's [`Action`]s into kernel effects: assigning the virtual IP
//! with netlink ([`wren_netlink::add_address`]) and announcing it when it becomes
//! master — a **gratuitous ARP** for IPv4, an **unsolicited neighbor
//! advertisement** for IPv6 — removing it when it becomes backup.
//!
//! One task owns every instance: per-instance reader tasks parse and validate
//! advertisements into a shared channel, and the central loop runs the FSMs, the
//! two timers (advertisement / master-down) and the `show vrrp` query channel.
//! Each instance is single-family (its virtual addresses are all IPv4 or all
//! IPv6); an IPv6 virtual router sources its advertisements from the interface's
//! link-local address, as the RFC requires.

use std::collections::HashMap;
use std::io;
use std::mem;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::FromRawFd;
use std::os::raw::c_void;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use wren_vrrp::packet::{MCAST_V4, MCAST_V6};
use wren_vrrp::{Action, Advertisement, Vrrp, VrrpConfig};

use crate::sockopt::{setsockopt_int, setsockopt_struct};
use crate::waiting::Waiting;

/// IANA protocol number for VRRP.
const VRRP_PROTO: i32 = 112;
/// The required TTL/hop-limit for VRRP advertisements (RFC 5798 §5.1.1.3) — a
/// receiver MUST drop anything lower, which scopes VRRP to the local link.
const VRRP_TTL: i32 = 255;
/// EtherType for ARP, for the gratuitous-ARP AF_PACKET socket.
const ETH_P_ARP: u16 = 0x0806;
/// The IPv6 all-nodes multicast group, the destination for an unsolicited NA.
const ALL_NODES_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);

/// Timestamp the completed snapshot, not the beginning of the poll. The Agent
/// can publish while its private file is being read; comparing that publication
/// with an earlier clock value would falsely reject it as future-dated. Genuine
/// future timestamps and snapshots that aged during the read remain invalid.
fn read_then_timestamp_agent(
    read: impl FnOnce() -> Option<wren_ha::Agent>,
    clock: impl FnOnce() -> u64,
) -> (Option<wren_ha::Agent>, u64) {
    let agent = read();
    let completed_ns = clock();
    (agent, completed_ns)
}

struct HaDecisionObservation {
    healthy: bool,
    healthy_after: bool,
    now: u64,
}

/// The Agent sample a request may carry: this coordinator's Agent, eligible,
/// and fresh when it was read. A stale or ineligible Agent makes the request
/// ineligible, so the witness (or the two-node election) does not renew this
/// member's authority and its lease runs out.
fn request_agent(reported: Option<wren_ha::Agent>, observed_ns: u64) -> Option<wren_ha::Agent> {
    reported.filter(|agent| agent.eligible && wren_ha::fresh(agent.updated_ns, observed_ns))
}

/// The term of the state this member still holds while it cannot ask for
/// authority (a data link or its Agent is not ready), 0 for none. The witness
/// lets an empty peer wait longer while such state exists. A stale Agent's
/// claim is not repeated. Witness mode only: the two-node election reads an ineligible
/// peer's request itself.
fn held_state_term(
    mode: wren_ha::Mode,
    reported: Option<&wren_ha::Agent>,
    observed_ns: u64,
) -> u64 {
    reported
        .filter(|a| mode == wren_ha::Mode::Witness && wren_ha::fresh(a.updated_ns, observed_ns))
        .map_or(0, |a| a.ready_term)
}

/// What decides the first announcement of a term before a tick's exchange.
struct AnnounceView<'a> {
    role: &'a wren_ha::Role,
    node: u8,
    boot: [u8; 16],
    now: u64,
    healthy: bool,
    cooldowns_clear: bool,
    owns_vips: bool,
    /// The request Agent (`request_agent`: fresh and eligible).
    agent: Option<&'a wren_ha::Agent>,
    announced_term: u64,
}

/// Announce a term's VIPs before this tick's exchange rather than after it.
/// The Agent acknowledged forwarding this term, and this member owns the VIPs
/// under an unexpired lease for it on its own clock: the state the announce
/// after the exchange would see. The exchange that follows an acknowledgement
/// records the new claim durably at the witness, so it is the slowest of a
/// takeover. Only the first announcement of a term moves; holding and release
/// stay with the decision after the exchange.
fn announce_before_exchange(view: &AnnounceView) -> bool {
    let role = view.role;
    view.owns_vips
        && role.vips_ready
        && role.authority.owner == view.node
        && role.authority.boot == view.boot
        && role.deadline_ns > view.now
        && view.healthy
        && view.cooldowns_clear
        && view
            .agent
            .is_some_and(|a| a.forwarding_term == role.authority.term)
        && view.announced_term != role.authority.term
}

/// Neither the VPN nor the VIP cooldown is running at `now`.
fn cooldowns_clear(now: u64, vpn_failed_until: u64, vip_failed_until: u64) -> bool {
    now >= vpn_failed_until && now >= vip_failed_until
}

/// Whether this member asks for (or to keep) authority: its links healthy, a
/// request Agent (`request_agent`: fresh and eligible), and no cooldown.
fn request_eligible(
    healthy_before: bool,
    agent: Option<&wren_ha::Agent>,
    cooldowns_clear: bool,
) -> bool {
    healthy_before && agent.is_some() && cooldowns_clear
}

/// The lease deadline after a reply. A witness reply moves it only when it
/// granted or the authority changed: a refused renewal leaves the running
/// lease to end on its own. A two-node reply always sets it, and a refusal
/// sets it to zero.
fn deadline_after_reply(
    mode: wren_ha::Mode,
    granted: bool,
    same_authority: bool,
    current: u64,
    offered: u64,
) -> u64 {
    if mode == wren_ha::Mode::TwoNode || granted || !same_authority {
        offered
    } else {
        current
    }
}

/// The exchange can outlive a tracked link: probe the links again, then read
/// the clock, so the probe's latency counts against the lease.
///
/// The Agent is not judged again here. Its freshness gates the request
/// (`request_agent`), and the lease deadline gates holding the VIPs
/// (`holds_vips`). Re-judging a 100 ms heartbeat after an exchange that may
/// itself take the 80 ms I/O budget left no margin and withdrew healthy owners.
fn observe_after_exchange(
    healthy_before: bool,
    health: impl FnOnce() -> bool,
    clock: impl FnOnce() -> u64,
) -> HaDecisionObservation {
    let healthy_after = health();
    HaDecisionObservation {
        healthy: healthy_before && healthy_after,
        healthy_after,
        now: clock(),
    }
}

/// Whether this member holds its VIPs after an exchange: healthy links, no
/// cooldown, and this node's own authority with its lease still running at
/// the decision instant. An Agent that went stale or ineligible stops the
/// renewals (`request_agent`), so the lease ends and this turns false within
/// one lease; its data plane is fenced on its own (process exit revokes the
/// pinned owner word, ineligibility closes the kernel deadline, a wedged Agent
/// stops extending it).
fn holds_vips(
    decision: &HaDecisionObservation,
    cooldowns_clear: bool,
    role: &wren_ha::Role,
    node: u8,
    boot: [u8; 16],
) -> bool {
    decision.healthy
        && cooldowns_clear
        && role.authority.owner == node
        && role.authority.boot == boot
        && role.deadline_ns > decision.now
}

/// Diagnostic-only snapshots. No value here participates in authority, freshness
/// or fencing decisions. Formatting/logging is off the coordinator task; enqueue
/// happens only after VIP release, so diagnostics never precede fencing.
mod withdrawal_diagnostics {
    use std::sync::mpsc::{sync_channel, SyncSender};

    const CAPACITY: usize = 32;
    const INTERVAL_NS: u64 = 1_000_000_000;

    #[derive(Clone, Copy, Debug)]
    pub(super) enum Event {
        Inactive,
        BindingAssumeFailure,
        Shutdown,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) enum AgentStatus {
        MissingOrUnreadable,
        IdentityMismatch,
        Ineligible,
        Future,
        Stale,
        Accepted,
    }

    #[derive(Clone, Copy, Debug)]
    pub(super) struct Observation {
        pub(super) observed_ns: u64,
        pub(super) updated_ns: Option<u64>,
        pub(super) eligible: Option<bool>,
        pub(super) identity_matches: bool,
        pub(super) status: AgentStatus,
    }

    impl Observation {
        pub(super) fn capture(
            agent: Option<&wren_ha::Agent>,
            config: &wren_ha::Config,
            boot: [u8; 16],
            now: u64,
        ) -> Self {
            let identity_matches = agent.is_some_and(|agent| {
                agent.cluster == config.cluster
                    && agent.node == config.node
                    && agent.coordinator_boot == boot
            });
            Self {
                observed_ns: now,
                updated_ns: agent.map(|agent| agent.updated_ns),
                eligible: agent.map(|agent| agent.eligible),
                identity_matches,
                status: classify_agent(
                    agent.map(|agent| (agent.updated_ns, agent.eligible)),
                    identity_matches,
                    now,
                ),
            }
        }
    }

    fn classify_agent(agent: Option<(u64, bool)>, identity_matches: bool, now: u64) -> AgentStatus {
        let Some((updated, eligible)) = agent else {
            return AgentStatus::MissingOrUnreadable;
        };
        // Match the existing identity -> eligible && fresh filter precedence.
        // The separately captured accepted flag remains the authoritative result.
        if !identity_matches {
            AgentStatus::IdentityMismatch
        } else if !eligible {
            AgentStatus::Ineligible
        } else if updated > now {
            AgentStatus::Future
        } else if !wren_ha::fresh(updated, now) {
            AgentStatus::Stale
        } else {
            AgentStatus::Accepted
        }
    }

    #[derive(Clone, Copy, Debug)]
    pub(super) struct Conditions {
        pub(super) healthy: bool,
        pub(super) healthy_before: bool,
        pub(super) healthy_after: bool,
        pub(super) agent_request_accepted: bool,
        pub(super) vpn_cooldown: bool,
        pub(super) vip_cooldown: bool,
        pub(super) owner_matches: bool,
        pub(super) authority_boot_matches: bool,
        pub(super) authority_expired: bool,
    }

    impl Conditions {
        pub(super) fn authority_expired(deadline: u64, now: u64) -> bool {
            deadline <= now
        }
    }

    // Every field is a fixed scalar/enum; no cluster IDs, policy hashes,
    // credentials, interface names or free-form error text enter this record.
    #[derive(Clone, Copy, Debug)]
    pub(super) struct Report {
        pub(super) event: Event,
        pub(super) node: u8,
        pub(super) decision_ns: u64,
        pub(super) observation: Option<Observation>,
        pub(super) pre_exchange_deadline_ns: u64,
        pub(super) deadline_ns: u64,
        pub(super) authority_term: u64,
        pub(super) authority_owner: u8,
        pub(super) conditions: Option<Conditions>,
    }

    #[derive(Default)]
    struct Budget {
        next_ns: u64,
        suppressed: u64,
    }

    impl Budget {
        fn admit(&mut self, now: u64) -> Option<u64> {
            if now == u64::MAX || now < self.next_ns {
                self.suppressed = self.suppressed.saturating_add(1);
                return None;
            }
            self.next_ns = now.saturating_add(INTERVAL_NS);
            Some(std::mem::take(&mut self.suppressed))
        }
    }

    pub(super) struct Reporter {
        sender: Option<SyncSender<(Report, u64, u64, u64)>>,
        budgets: [Budget; 3],
        dropped: u64,
    }

    impl Reporter {
        pub(super) fn new() -> Self {
            let (sender, receiver) = sync_channel::<(Report, u64, u64, u64)>(CAPACITY);
            let started = std::thread::Builder::new()
                .name("ha-withdraw-log".into())
                .spawn(move || {
                    // This coordinator owns the sole sender. Dropping it closes
                    // the channel and exits this thread after the bounded tail;
                    // never join a potentially blocked logging thread in HA.
                    while let Ok((report, released_ns, suppressed, dropped)) = receiver.recv() {
                        let observed = report.observation;
                        let condition = report.conditions;
                        tracing::info!(
                            target: "wren::ha_withdrawal",
                            event = ?report.event, node = report.node,
                            decision_ns = report.decision_ns, released_ns,
                            observation_ns = ?observed.map(|o| o.observed_ns),
                            agent_updated_ns = ?observed.and_then(|o| o.updated_ns),
                            agent_age_at_observation_ns = ?observed.and_then(|o| o.updated_ns.and_then(|at| o.observed_ns.checked_sub(at))),
                            agent_age_at_decision_ns = ?observed.and_then(|o| o.updated_ns.and_then(|at| report.decision_ns.checked_sub(at))),
                            agent_status = ?observed.map(|o| o.status),
                            agent_eligible = ?observed.and_then(|o| o.eligible),
                            agent_identity_matches = ?observed.map(|o| o.identity_matches),
                            agent_request_accepted = ?condition.map(|c| c.agent_request_accepted),
                            healthy = ?condition.map(|c| c.healthy),
                            healthy_before = ?condition.map(|c| c.healthy_before),
                            healthy_after = ?condition.map(|c| c.healthy_after),
                            vpn_cooldown = ?condition.map(|c| c.vpn_cooldown),
                            vip_cooldown = ?condition.map(|c| c.vip_cooldown),
                            owner_matches = ?condition.map(|c| c.owner_matches),
                            authority_boot_matches = ?condition.map(|c| c.authority_boot_matches),
                            authority_expired = ?condition.map(|c| c.authority_expired),
                            pre_exchange_deadline_ns = report.pre_exchange_deadline_ns,
                            deadline_ns = report.deadline_ns,
                            remaining_ns = report.deadline_ns.saturating_sub(report.decision_ns),
                            authority_term = report.authority_term,
                            authority_owner = report.authority_owner,
                            suppressed, queue_dropped = dropped,
                            "HA VIP withdrawal decision"
                        );
                    }
                })
                .is_ok();
            Self {
                sender: started.then_some(sender),
                budgets: std::array::from_fn(|_| Budget::default()),
                dropped: 0,
            }
        }

        pub(super) fn after_release(&mut self, report: Report) {
            let Some(sender) = self.sender.as_ref() else {
                return;
            };
            let released_ns = wren_ha::now_ns();
            let Some(suppressed) = self.budgets[report.event as usize].admit(released_ns) else {
                return;
            };
            if sender
                .try_send((report, released_ns, suppressed, self.dropped))
                .is_err()
            {
                self.dropped = self.dropped.saturating_add(1);
            } else {
                self.dropped = 0;
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn agent_reason_matches_existing_filter_order_and_freshness_boundary() {
            let now = 2 * wren_ha::FRESH_NS;
            assert_eq!(
                classify_agent(None, false, now),
                AgentStatus::MissingOrUnreadable
            );
            assert_eq!(
                classify_agent(Some((now, true)), false, now),
                AgentStatus::IdentityMismatch
            );
            assert_eq!(
                classify_agent(Some((0, false)), true, now),
                AgentStatus::Ineligible
            );
            assert_eq!(
                classify_agent(Some((now + 1, true)), true, now),
                AgentStatus::Future
            );
            assert_eq!(
                classify_agent(Some((now - wren_ha::FRESH_NS - 1, true)), true, now),
                AgentStatus::Stale
            );
            assert_eq!(
                classify_agent(Some((now - wren_ha::FRESH_NS, true)), true, now),
                AgentStatus::Accepted
            );
        }

        #[test]
        fn authority_expiration_matches_strict_live_deadline() {
            assert!(!Conditions::authority_expired(101, 100));
            assert!(Conditions::authority_expired(100, 100));
            assert!(Conditions::authority_expired(99, 100));
            assert!(Conditions::authority_expired(0, u64::MAX));
        }

        #[test]
        fn bounded_queue_does_not_wait_and_closes_when_coordinator_drops_sender() {
            let (sender, receiver) = sync_channel(CAPACITY);
            for value in 0..CAPACITY {
                sender.try_send(value).unwrap();
            }
            assert!(matches!(
                sender.try_send(0),
                Err(std::sync::mpsc::TrySendError::Full(_))
            ));
            drop(sender);
            assert_eq!(receiver.into_iter().count(), CAPACITY);
        }

        #[test]
        fn budget_suppression_does_not_slide_window_or_overflow_clock() {
            let mut budget = Budget::default();
            assert_eq!(budget.admit(5), Some(0));
            assert_eq!(budget.admit(6), None);
            assert_eq!(budget.admit(7), None);
            assert_eq!(budget.admit(5 + INTERVAL_NS), Some(2));
            assert_eq!(budget.admit(u64::MAX), None);
        }
    }
}

/// Retry startup announcements, then refresh neighbor learning while master.
/// A successful send only means the local kernel accepted the frame; a switch
/// recovering at the same time may still miss it.
#[derive(Default)]
struct AnnouncementTimer {
    deadline: Option<Instant>,
    retries: u8,
}

impl AnnouncementTimer {
    fn arm(&mut self, now: Instant) {
        self.retries = 2;
        self.deadline = Some(now + Duration::from_millis(100));
    }

    fn cancel(&mut self) {
        self.deadline = None;
        self.retries = 0;
    }

    fn due(&mut self, now: Instant) -> bool {
        if !self.deadline.is_some_and(|deadline| now >= deadline) {
            return false;
        }
        self.retries = self.retries.saturating_sub(1);
        let delay = if self.retries > 0 {
            Duration::from_millis(100)
        } else {
            Duration::from_secs(30)
        };
        self.deadline = Some(now + delay);
        true
    }
}

/// One virtual router as resolved by `main.rs` from `[[vrrp]]`.
#[derive(Clone)]
pub struct InstanceConfig {
    /// The interface the virtual router runs on.
    pub interface: String,
    /// Virtual Router ID (1–255).
    pub vrid: u8,
    /// Our priority (1–255; 255 = address owner).
    pub priority: u8,
    /// Advertisement interval in centiseconds.
    pub advert_int_cs: u16,
    /// Whether to preempt a lower-priority master.
    pub preempt: bool,
    /// The virtual IP address(es) — all of one family.
    pub addresses: Vec<IpAddr>,
    /// The interface the virtual addresses are installed on and announced from.
    /// Usually the same as `interface`; a firewall with many tagged segments
    /// runs the election on one link and holds the address on another.
    pub address_interface: String,
    /// The prefix length to assign each virtual address with.
    pub prefix_len: u8,
    /// Interfaces to track: while any is down, the effective priority drops by
    /// `priority_decrement` so a healthier peer can take over.
    pub track_interfaces: Vec<String>,
    /// How much to subtract from the base priority while a tracked interface is down.
    pub priority_decrement: u8,
}

fn ha_interfaces_healthy(configs: &[InstanceConfig], wireguard: &[String]) -> bool {
    ha_interfaces_healthy_with(
        configs,
        wireguard,
        iface_running,
        |name| iface_index(name).is_some(),
        |name| read_mac(name).is_some(),
    )
}

/// Keep the exact existing address-link/index/MAC and tracked-link predicate in
/// one place for both observations. WireGuard only exempts the address-link MAC.
fn ha_interfaces_healthy_with(
    configs: &[InstanceConfig],
    wireguard: &[String],
    mut running: impl FnMut(&str) -> bool,
    mut indexed: impl FnMut(&str) -> bool,
    mut mac: impl FnMut(&str) -> bool,
) -> bool {
    configs.iter().all(|config| {
        running(&config.address_interface)
            && indexed(&config.address_interface)
            && (wireguard.contains(&config.address_interface) || mac(&config.address_interface))
            && config.track_interfaces.iter().all(|name| running(name))
    })
}

/// A read-only `show vrrp` query, answered from the instances the runner owns.
#[derive(Debug)]
pub enum VrrpQuery {
    /// List every virtual router and its state.
    Instances,
}

/// A [`VrrpQuery`] paired with the channel to answer it on.
pub type VrrpQueryRequest = crate::query::QueryRequest<VrrpQuery>;

/// The control socket keeps one sender while the supervisor replaces actors.
pub type QuerySender = mpsc::Sender<VrrpQueryRequest>;
/// The running actor's query sender, swapped by the reload supervisor.
pub type QueryRoute = crate::query::QueryRoute<VrrpQuery>;

/// The VRRP [query broker](crate::query::broker), with VRRP's own replies for a
/// stopped or replaced actor.
pub fn query_broker(capacity: usize) -> (QuerySender, QueryRoute) {
    crate::query::broker(
        capacity,
        crate::query::Unrouted {
            stopped: "VRRP is not configured\n".into(),
            unavailable: "VRRP is reloading\n".into(),
        },
    )
}

/// A reload signals the old actor asynchronously. Wait for its exclusive lock
/// before touching VIPs or role files, rather than losing the replacement actor.
async fn coordinator_lock(
    path: &std::path::Path,
    stop: &mut tokio::sync::watch::Receiver<bool>,
) -> Result<Option<std::fs::File>> {
    use std::{
        fs::OpenOptions,
        os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    };
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let until = Instant::now() + Duration::from_secs(2);
    loop {
        if *stop.borrow() {
            return Ok(None);
        }
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(Some(file));
        }
        let error = std::io::Error::last_os_error();
        anyhow::ensure!(
            error.kind() == std::io::ErrorKind::WouldBlock
                || error.raw_os_error() == Some(libc::EINTR),
            "HA coordinator lock failed: {error}"
        );
        anyhow::ensure!(
            Instant::now() < until,
            "HA coordinator lock remains held by another actor/process"
        );
        tokio::select! {_=tokio::time::sleep(Duration::from_millis(5))=>{},_=stop.changed()=>{return Ok(None);}}
    }
}

/// A validated advertisement forwarded from a reader task to the central loop.
struct AdvIn {
    idx: usize,
    ifindex: u32,
    priority: u8,
    adver_int_cs: u16,
    src: IpAddr,
}

/// One running virtual router: its FSM, socket, interface facts and timers.
struct Instance {
    fsm: Vrrp,
    ifname: String,
    ifindex: u32,
    /// Where the virtual addresses live. Equal to `ifname` unless the
    /// configuration separates the election link from the served one — in which
    /// case the address, the gratuitous ARP and the unsolicited neighbour
    /// advertisement all belong here, where the hosts using the address are.
    addr_ifname: String,
    addr_ifindex: u32,
    addr_mac: [u8; 6],
    primary: IpAddr,
    prefix_len: u8,
    addresses: Vec<IpAddr>,
    ipv6: bool,
    sock: Arc<UdpSocket>,
    reader: tokio::task::JoinHandle<()>,
    /// The configured priority before any tracking penalty.
    base_priority: u8,
    /// Interfaces whose state lowers the effective priority while down.
    track_interfaces: Vec<String>,
    /// The penalty applied while any tracked interface is down.
    priority_decrement: u8,
    /// Whether a tracked interface was down at the last poll (to log transitions).
    tracked_down: bool,
    /// When the next advertisement is due (Master only).
    adver_deadline: Option<Instant>,
    /// When the master is declared down (Backup only).
    master_down_deadline: Option<Instant>,
    announcements: AnnouncementTimer,
}

impl Drop for Instance {
    fn drop(&mut self) {
        self.reader.abort();
        if self.fsm.state() == wren_vrrp::State::Master {
            release_vip(self);
        }
    }
}

/// Set up the virtual router `cfg` on its open socket and start its election, if its
/// interfaces are ready for one. `idx` is its place among the instances.
async fn start_instance(
    idx: usize,
    cfg: InstanceConfig,
    ifindex: u32,
    sock: UdpSocket,
    adv_tx: &mpsc::Sender<AdvIn>,
) -> Instance {
    let ipv6 = is_ipv6(&cfg);
    let sock = Arc::new(sock);
    let primary = iface_primary(&cfg.interface, ipv6, &cfg.addresses).unwrap_or(if ipv6 {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    } else {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    });
    let fsm = Vrrp::new(VrrpConfig {
        vrid: cfg.vrid,
        priority: cfg.priority,
        advert_int_cs: cfg.advert_int_cs,
        preempt: cfg.preempt,
        local_primary: primary,
        addresses: cfg.addresses.clone(),
    });

    // A reader task validates advertisements into the shared channel.
    let rsock = sock.clone();
    let tx = adv_tx.clone();
    let vrid = cfg.vrid;
    let addresses = cfg.addresses.clone();
    let reader =
        tokio::spawn(
            async move { read_loop(idx, ifindex, rsock, vrid, addresses, ipv6, tx).await },
        );

    // Resolve the served link separately. If it is absent, stay inactive;
    // putting a tenant VIP on the sync link is never a valid fallback.
    let addr_ifname = cfg.address_interface;
    let addr_ifindex = iface_index(&addr_ifname).unwrap_or(0);
    let addr_mac = read_mac(&addr_ifname).unwrap_or([0; 6]);
    let mut inst = Instance {
        fsm,
        ifname: cfg.interface,
        ifindex,
        addr_ifname,
        addr_ifindex,
        addr_mac,
        primary,
        prefix_len: cfg.prefix_len,
        addresses: cfg.addresses,
        ipv6,
        sock,
        reader,
        base_priority: cfg.priority,
        track_interfaces: cfg.track_interfaces,
        priority_decrement: cfg.priority_decrement,
        tracked_down: false,
        adver_deadline: None,
        master_down_deadline: None,
        announcements: AnnouncementTimer::default(),
    };
    info!(
        vrid = inst.fsm.vrid(),
        interface = %inst.ifname,
        priority = inst.fsm.priority(),
        family = if ipv6 { "ipv6" } else { "ipv4" },
        "VRRP virtual router starting",
    );
    if !primary.is_unspecified()
        && addr_ifindex != 0
        && iface_running(&inst.ifname)
        && iface_running(&inst.addr_ifname)
    {
        let actions = inst.fsm.on_startup();
        apply_actions(&mut inst, actions).await;
    }
    inst
}

/// Whether the virtual router serves IPv6 addresses; all of its addresses are of one family.
fn is_ipv6(cfg: &InstanceConfig) -> bool {
    cfg.addresses.first().is_some_and(|a| a.is_ipv6())
}

/// Run every configured virtual router until cancelled. One whose interface does not exist
/// yet starts when it appears, and does not keep the others from running. `queries` answers
/// `show vrrp`.
pub async fn run(
    configs: Vec<InstanceConfig>,
    mut queries: mpsc::Receiver<VrrpQueryRequest>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    let (adv_tx, mut adv_rx) = mpsc::channel::<AdvIn>(256);
    let mut instances: Vec<Instance> = Vec::new();
    let mut waiting = Waiting::new("VRRP");
    for cfg in configs {
        waiting.add(cfg.interface.clone(), cfg);
    }
    // Link loss must not add a whole second to a sub-second VRRP election.
    let mut track_poll = tokio::time::interval(Duration::from_millis(100));

    loop {
        let next = next_deadline(&instances);
        let timer = async {
            match next {
                Some(d) => tokio::time::sleep_until(tokio::time::Instant::from_std(d)).await,
                None => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            // Graceful shutdown (M10): relinquish mastership immediately by
            // advertising priority 0 (RFC 5798 §6.4.3) so a Backup takes over
            // now instead of after the master-down interval, then exit.
            _ = shutdown.changed() => {
                info!("VRRP shutting down; releasing mastership (priority 0)");
                for inst in instances.iter_mut() {
                    let actions = inst.fsm.on_shutdown();
                    apply_actions(inst, actions).await;
                }
                return Ok(());
            }
            // The first tick is immediate and starts what can be started.
            _ = track_poll.tick() => {
                for (_, cfg, (ifindex, sock)) in waiting.poll(|name, cfg| {
                    let (ifindex, sock) = open_vrrp_socket(name, is_ipv6(cfg))?;
                    Ok((ifindex, UdpSocket::from_std(sock)?))
                }) {
                    let idx = instances.len();
                    instances.push(start_instance(idx, cfg, ifindex, sock, &adv_tx).await);
                }
                let mut present = Present::default();
                for (idx, inst) in instances.iter_mut().enumerate() {
                    poll_primary(inst, idx, &adv_tx, &mut present).await;
                    poll_tracking(inst).await;
                }
            }
            Some(adv) = adv_rx.recv() => {
                if let Some(inst) = instances.get_mut(adv.idx) {
                    if inst.ifindex != adv.ifindex || inst.primary.is_unspecified() {
                        continue;
                    }
                    let actions = inst.fsm.on_advertisement(adv.priority, adv.adver_int_cs, adv.src);
                    apply_actions(inst, actions).await;
                }
            }
            _ = timer => {
                let now = Instant::now();
                for inst in instances.iter_mut() {
                    // Fire whichever timer is due; clear it first so a missing
                    // re-arm cannot busy-loop.
                    if inst.adver_deadline.is_some_and(|d| now >= d) {
                        inst.adver_deadline = None;
                        let actions = inst.fsm.on_adver_timer();
                        apply_actions(inst, actions).await;
                    }
                    if inst.master_down_deadline.is_some_and(|d| now >= d) {
                        inst.master_down_deadline = None;
                        let actions = inst.fsm.on_master_down_timer();
                        apply_actions(inst, actions).await;
                    }
                    if inst.announcements.due(now) {
                        announce_vips(inst);
                    }
                }
            }
            Some(req) = queries.recv() => {
                let _ = req.respond.send(render_instances(&instances, waiting.items()));
            }
        }
    }
}

/// All VIPs in a leased HA appliance share one authority, rather than electing
/// WAN and LAN independently. A paused coordinator cannot extend the absolute
/// lease deadline consumed by the kernel guard.
pub async fn run_ha(
    configs: Vec<InstanceConfig>,
    config: wren_ha::Config,
    mut queries: mpsc::Receiver<VrrpQueryRequest>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    use std::path::Path;
    use wren_ha::{Agent, Authority, Request, Role, AGENT_PATH, ROLE_PATH};
    config.validate()?;
    anyhow::ensure!(!configs.is_empty(), "HA requires virtual addresses");
    std::fs::create_dir_all("/run/velstra/ha")?;
    let Some(_lock) =
        coordinator_lock(Path::new("/run/velstra/ha/coordinator.lock"), &mut shutdown).await?
    else {
        return Ok(());
    };
    let mut binding = LeaseBindings {
        configs,
        owns: false,
    };
    // Remove addresses left by a previously killed process before requesting
    // new authority. The kernel guard remains closed throughout startup.
    binding.release();
    let boot = wren_ha::random()?;
    let mut role = Role {
        cluster: config.cluster.clone(),
        node: config.node,
        coordinator_boot: boot,
        authority: Authority::default(),
        deadline_ns: 0,
        updated_ns: wren_ha::now_ns(),
        vips_ready: false,
        vpn_ready: false,
        claimed_ready_term: 0,
        claimed_agent_boot: [0; 16],
    };
    wren_ha::write_private(Path::new(ROLE_PATH), &role, false)?;
    let mut peer_control = if config.mode == wren_ha::Mode::TwoNode {
        warn!("two-node HA has no independent quorum: a total control-path partition can activate both members; use witness mode for partition-exclusive ownership");
        // Sentinel intentionally holds links down until the new data-plane
        // hooks are attached. Wren can start before networkd restores the
        // control IPs. Retain the sole-writer lock and closed role while waiting;
        // never bind a wildcard/freebind socket or begin the election early.
        let Some(peers) = wait_for_peer_bind(&mut shutdown, || {
            wren_ha::two_node::PeerCoordinator::start(config.clone(), boot)
        })
        .await?
        else {
            return Ok(());
        };
        Some(peers)
    } else {
        None
    };
    let mut poll = tokio::time::interval(Duration::from_millis(wren_ha::POLL_MS));
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // The lease budget assumes an exchange well inside `io_ms`. A witness
    // that answers, but too slowly, looks healthy until the first lost reply
    // fences the pair, so say so while it still works.
    let mut slow_warned: Option<Instant> = None;
    let mut agent_seen: Option<Agent> = None;
    let mut announcements = AnnouncementTimer::default();
    let mut announced_term = 0;
    let mut rekey = RekeyTask::default();
    let mut rekey_term = 0;
    let mut vpn_failed_until = 0;
    let mut vip_failed_until = 0;
    let mut withdrawal_reporter = withdrawal_diagnostics::Reporter::new();
    let mut last_observation = None;
    let mut pre_exchange_deadline_ns = 0;
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                let withdrawal = binding.owns.then_some(withdrawal_diagnostics::Report {
                    event: withdrawal_diagnostics::Event::Shutdown,
                    node: config.node, decision_ns: wren_ha::now_ns(), observation: last_observation,
                    pre_exchange_deadline_ns, deadline_ns: role.deadline_ns,
                    authority_term: role.authority.term, authority_owner: role.authority.owner,
                    conditions: None,
                });
                role.deadline_ns = 0; role.vips_ready = false;
                wren_ha::write_private(Path::new(ROLE_PATH), &role, false)?;
                binding.release();
                if let Some(report) = withdrawal { withdrawal_reporter.after_release(report); }
                return Ok(());
            }
            Some(query) = queries.recv() => {
                let active = role.deadline_ns > wren_ha::now_ns() && binding.owns;
                let state = if active { "Master".to_string() } else {
                    match standby_unready(agent_seen.as_ref(), &role, wren_ha::now_ns()) {
                        Some(reason) => format!("Backup (not ready: {reason})"),
                        None => "Backup".to_string(),
                    }
                };
                let mut text = format!("HA {state} node={} term={} owner={} lease-ms={}\n",
                    config.node, role.authority.term, role.authority.owner,
                    role.deadline_ns.saturating_sub(wren_ha::now_ns()) / 1_000_000);
                for c in &binding.configs { text.push_str(&format!("vrid={} interface={} {state} {:?}\n", c.vrid, c.address_interface, c.addresses)); }
                let _ = query.respond.send(text);
            }
            _ = poll.tick() => {
                let now = wren_ha::now_ns();
                pre_exchange_deadline_ns = role.deadline_ns;
                if rekey.0.as_ref().is_some_and(|task|task.is_finished()) {
                    let result = rekey.0.take().expect("finished rekey").await;
                    match result {
                        Ok(Ok(())) if rekey_term==role.authority.term => role.vpn_ready=true,
                        Ok(Ok(())) => {},
                        failure => {
                            if let Ok(Err(error)) = failure {warn!(error=format_args!("{error:#}"),"HA VPN reconstruction failed; relinquishing authority");}
                            else {warn!("HA VPN reconstruction task failed; relinquishing authority");}
                            vpn_failed_until=now.saturating_add(1_000_000_000);role.deadline_ns=0;role.vpn_ready=false;
                        }
                    }
                }
                let (raw_reported, observed_ns) = read_then_timestamp_agent(
                    || wren_ha::read_private::<Agent>(Path::new(AGENT_PATH)).ok(),
                    wren_ha::now_ns);
                last_observation = Some(withdrawal_diagnostics::Observation::capture(
                    raw_reported.as_ref(), &config, boot, observed_ns));
                let reported = raw_reported
                    .filter(|a| a.cluster == config.cluster && a.node == config.node
                        && a.coordinator_boot == boot);
                let agent = request_agent(reported.clone(), observed_ns);
                agent_seen = reported;
                let healthy_before = ha_interfaces_healthy(&binding.configs, &config.wireguard);
                let agent_request_accepted = agent.is_some();
                if announce_before_exchange(&AnnounceView { role: &role, node: config.node, boot, now,
                    healthy: healthy_before, cooldowns_clear: cooldowns_clear(now, vpn_failed_until, vip_failed_until),
                    owns_vips: binding.owns, agent: agent.as_ref(), announced_term }) {
                    // The tunnels first, as after the exchange: neighbours must
                    // not move here before WireGuard is being brought up.
                    start_vpn_promote(&config, &mut role, &mut rekey, &mut rekey_term);
                    info!(term=role.authority.term, node=config.node, "HA promoted; announcing all VIPs");
                    binding.announce(); announcements.arm(Instant::now()); announced_term = role.authority.term;
                }
                let request = Request { cluster: config.cluster.clone(), node: config.node,
                    boot, agent_boot: agent.as_ref().map_or([0;16],|a|a.agent_boot), priority: config.priority, preempt: config.preempt,
                    ready_term: agent.as_ref().map_or_else(
                        || held_state_term(config.mode, agent_seen.as_ref(), observed_ns), |a| a.ready_term),
                    policy: agent.as_ref().map_or(role.authority.policy, |a| a.policy),
                    eligible: request_eligible(healthy_before, agent.as_ref(), cooldowns_clear(now, vpn_failed_until, vip_failed_until)) };
                let asked = Instant::now();
                let answer = if let Some(peers) = &mut peer_control {
                    peers.step(&request, role.deadline_ns, role.vips_ready).await
                } else { wren_ha::exchange(&config, &request).await };
                let took = asked.elapsed();
                if config.mode == wren_ha::Mode::Witness && took > Duration::from_millis(config.io_ms * 3 / 4)
                    && slow_warned.is_none_or(|at| at.elapsed() > Duration::from_secs(60)) {
                    slow_warned = Some(Instant::now());
                    warn!(elapsed_ms = took.as_millis() as u64, io_ms = config.io_ms, lease_ms = config.lease_ms,
                        "HA witness exchange is close to or beyond its I/O budget; raise lease-ms and io-timeout-ms on both members and the witness, or move the witness closer");
                }
                match answer {
                    Ok((reply, deadline)) => {
                        let same = role.authority == reply.authority;
                        role.authority = reply.authority;
                        role.deadline_ns = deadline_after_reply(config.mode, reply.granted, same, role.deadline_ns, deadline);
                        if !same {debug!(authority=?role.authority,ready_term=request.ready_term,granted=reply.granted,"HA authority generation changed");role.vpn_ready=false;rekey.cancel();rekey_term=0;}
                        role.claimed_ready_term=reply.claim.ready_term;role.claimed_agent_boot=reply.claim.agent_boot;
                    }
                    Err(error) => { debug!(error = format_args!("{error:#}"), "HA authority renewal unavailable; existing deadline cannot be extended"); }
                }
                let decision = observe_after_exchange(healthy_before,
                    || ha_interfaces_healthy(&binding.configs, &config.wireguard), wren_ha::now_ns);
                let active = holds_vips(&decision,
                    cooldowns_clear(decision.now, vpn_failed_until, vip_failed_until), &role, config.node, boot);
                let healthy = decision.healthy;
                let now = decision.now;
                let withdrawal = withdrawal_diagnostics::Report {
                    event: withdrawal_diagnostics::Event::Inactive,
                    node: config.node, decision_ns: now, observation: last_observation,
                    pre_exchange_deadline_ns, deadline_ns: role.deadline_ns,
                    authority_term: role.authority.term, authority_owner: role.authority.owner,
                    conditions: Some(withdrawal_diagnostics::Conditions {
                        healthy, healthy_before, healthy_after: decision.healthy_after,
                        agent_request_accepted,
                        vpn_cooldown: now < vpn_failed_until, vip_cooldown: now < vip_failed_until,
                        owner_matches: role.authority.owner == config.node,
                        authority_boot_matches: role.authority.boot == boot,
                        authority_expired: withdrawal_diagnostics::Conditions::authority_expired(role.deadline_ns, now),
                    }),
                };
                if active {
                    match binding.assume() {
                        Ok(changed) => {role.vips_ready = true;if changed {announced_term=0;}},
                        Err(error) => {
                            warn!(%error, "HA VIP transaction failed; fencing"); role.deadline_ns = 0; role.vips_ready = false; vip_failed_until=now.saturating_add(1_000_000_000); binding.release();
                            withdrawal_reporter.after_release(withdrawal_diagnostics::Report {
                                event: withdrawal_diagnostics::Event::BindingAssumeFailure, ..withdrawal
                            });
                        }
                    }
                } else {
                    role.deadline_ns = 0; role.vips_ready = false;
                    if binding.owns {binding.release(); withdrawal_reporter.after_release(withdrawal);} announcements.cancel(); announced_term = 0;
                    rekey.cancel();rekey_term=0;role.vpn_ready=false;
                }
                if active && role.vips_ready && agent.as_ref().is_some_and(|a| a.forwarding_term==role.authority.term) {
                    start_vpn_promote(&config, &mut role, &mut rekey, &mut rekey_term);
                }
                role.updated_ns = now;
                wren_ha::write_private(Path::new(ROLE_PATH), &role, false)?;
                // Advertise only after the agent acknowledged opening this term.
                if binding.owns && agent.as_ref().is_some_and(|a| a.forwarding_term == role.authority.term)
                    && role.deadline_ns > wren_ha::now_ns() {
                    if announced_term != role.authority.term {
                        info!(term=role.authority.term, node=config.node, "HA promoted; announcing all VIPs");
                        binding.announce(); announcements.arm(Instant::now()); announced_term = role.authority.term;
                    } else if announcements.due(Instant::now()) { binding.announce(); }
                }
            }
        }
    }
}

/// Retry only the transient missing-local-address condition. Port conflicts,
/// permissions and malformed configuration must remain explicit hard failures.
/// The caller must publish a closed role before entering this cancellable wait.
async fn wait_for_peer_bind<T, F, Fut>(
    shutdown: &mut tokio::sync::watch::Receiver<bool>,
    mut attempt: F,
) -> Result<Option<T>>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T>>,
{
    let mut waiting = false;
    loop {
        if *shutdown.borrow() || shutdown.has_changed().is_err() {
            return Ok(None);
        }
        let result = tokio::select! {
            biased;
            _ = shutdown.changed() => return Ok(None),
            result = attempt() => result,
        };
        match result {
            Ok(value) => {
                if waiting {
                    info!("HA peer control addresses are available; starting fenced election quarantine");
                }
                return Ok(Some(value));
            }
            Err(error)
                if error
                    .downcast_ref::<io::Error>()
                    .is_some_and(|error| error.raw_os_error() == Some(libc::EADDRNOTAVAIL)) =>
            {
                if !waiting {
                    warn!(
                        error = format_args!("{error:#}"),
                        "HA peer control address unavailable; role remains fenced while waiting"
                    );
                    waiting = true;
                }
            }
            Err(error) => return Err(error),
        }
        tokio::select! {
            biased;
            _ = shutdown.changed() => return Ok(None),
            _ = tokio::time::sleep(Duration::from_millis(100)) => {}
        }
    }
}

/// Why a standby could not take over now, as `show vrrp` reports it. The
/// agent's own report is the evidence; the witness would refuse the same
/// standby for the same reasons.
fn standby_unready(
    agent: Option<&wren_ha::Agent>,
    role: &wren_ha::Role,
    now: u64,
) -> Option<&'static str> {
    let Some(agent) = agent.filter(|a| wren_ha::fresh(a.updated_ns, now)) else {
        return Some("data-plane agent is not reporting");
    };
    if role.authority.term > 0 && agent.policy != role.authority.policy {
        return Some("policy differs from the owner's; awaiting configuration sync");
    }
    if !agent.eligible {
        return Some(if agent.ready_term == 0 {
            "no complete state snapshot from the owner"
        } else {
            "state snapshot is stale"
        });
    }
    if agent.ready_term == 0 && role.authority.term > 0 {
        return Some("fresh data-plane agent has no state snapshot yet");
    }
    None
}

/// Start bringing this member's HA WireGuard interfaces up for its term, once
/// per term (`rekey_term`). Without HA WireGuard the VPN is ready at once.
fn start_vpn_promote(
    config: &wren_ha::Config,
    role: &mut wren_ha::Role,
    rekey: &mut RekeyTask,
    rekey_term: &mut u64,
) {
    if *rekey_term == role.authority.term {
        return;
    }
    rekey.cancel();
    *rekey_term = role.authority.term;
    if config.wireguard.is_empty() {
        role.vpn_ready = true;
    } else {
        rekey.0 = Some(tokio::spawn(wren_ha::wireguard::promote(
            config.clone(),
            role.clone(),
        )));
    }
}

#[derive(Default)]
struct RekeyTask(Option<tokio::task::JoinHandle<Result<()>>>);
impl RekeyTask {
    fn cancel(&mut self) {
        if let Some(task) = self.0.take() {
            task.abort();
        }
    }
}
impl Drop for RekeyTask {
    fn drop(&mut self) {
        self.cancel();
    }
}

struct LeaseBindings {
    configs: Vec<InstanceConfig>,
    owns: bool,
}
impl LeaseBindings {
    fn assume(&mut self) -> Result<bool> {
        let mut changed = false;
        for c in &self.configs {
            let present = iface_addresses(&c.address_interface).unwrap_or_default();
            for vip in &c.addresses {
                if !present.contains(vip) {
                    wren_netlink::add_virtual_address(&c.address_interface, *vip, c.prefix_len)?;
                    changed = true;
                }
            }
        }
        self.owns = true;
        Ok(changed)
    }
    fn release(&mut self) {
        for c in &self.configs {
            for vip in &c.addresses {
                if let Err(error) =
                    wren_netlink::del_address(&c.address_interface, *vip, c.prefix_len)
                {
                    debug!(%error, %vip, "removing HA VIP");
                }
            }
        }
        self.owns = false;
    }
    fn announce(&self) {
        for c in &self.configs {
            if let (Some(index), Some(mac)) = (
                iface_index(&c.address_interface),
                read_mac(&c.address_interface),
            ) {
                for vip in &c.addresses {
                    let result = match vip {
                        IpAddr::V4(v4) => send_gratuitous_arp(index, mac, *v4),
                        IpAddr::V6(v6) => send_unsolicited_na(index, mac, *v6),
                    };
                    if let Err(error) = result {
                        debug!(%error, %vip, "announcing HA VIP");
                    }
                }
            }
        }
    }
}
impl Drop for LeaseBindings {
    fn drop(&mut self) {
        if self.owns {
            self.release();
        }
    }
}

/// The earliest of all instances' armed timers, or `None` if none is armed.
fn next_deadline(instances: &[Instance]) -> Option<Instant> {
    instances
        .iter()
        .flat_map(|i| {
            [
                i.adver_deadline,
                i.master_down_deadline,
                i.announcements.deadline,
            ]
        })
        .flatten()
        .min()
}

/// Carry one transition's [`Action`]s into the kernel and timers.
async fn apply_actions(inst: &mut Instance, actions: Vec<Action>) {
    for action in actions {
        match action {
            Action::SendAdvert => send_advert(inst, inst.fsm.priority()).await,
            Action::SendAdvertZero => send_advert(inst, 0).await,
            Action::AssumeVip => {
                if let Err(error) = assume_vip(inst) {
                    warn!(vrid = inst.fsm.vrid(), %error, "VIP installation failed; withdrawing mastership");
                    send_advert(inst, 0).await;
                    inst.fsm.on_shutdown();
                    inst.adver_deadline = None;
                    inst.master_down_deadline = None;
                    inst.announcements.cancel();
                    release_vip(inst);
                    return;
                }
                inst.announcements.arm(Instant::now());
            }
            Action::ReleaseVip => {
                inst.announcements.cancel();
                release_vip(inst);
            }
            Action::ArmAdverTimer(cs) => {
                inst.adver_deadline = Some(Instant::now() + cs_to_dur(cs));
                inst.master_down_deadline = None; // mutually exclusive with backup
            }
            Action::ArmMasterDownTimer(cs) => {
                inst.master_down_deadline = Some(Instant::now() + cs_to_dur(cs));
                inst.adver_deadline = None;
            }
            Action::CancelAdverTimer => inst.adver_deadline = None,
            Action::CancelMasterDownTimer => inst.master_down_deadline = None,
        }
    }
}

/// DHCP and address changes can occur after the daemon starts. Never elect
/// ourselves using an unspecified address or a VIP left by an earlier election.
async fn poll_primary(
    inst: &mut Instance,
    idx: usize,
    adv_tx: &mpsc::Sender<AdvIn>,
    present: &mut Present,
) {
    let election_index = iface_index(&inst.ifname);
    let address_index = iface_index(&inst.addr_ifname);
    let address_mac = read_mac(&inst.addr_ifname);
    let next = if iface_running(&inst.ifname)
        && iface_running(&inst.addr_ifname)
        && address_index.is_some()
        && address_mac.is_some()
    {
        let Some(addresses) = present.on(&inst.ifname) else {
            // Not known now, which is no reason to give up the election.
            return;
        };
        primary_among(addresses, inst.ipv6, &inst.addresses)
    } else {
        None
    };
    if next.is_none()
        && inst.primary.is_unspecified()
        && inst.fsm.state() == wren_vrrp::State::Initialize
    {
        return;
    }
    let same_links = election_index == Some(inst.ifindex)
        && address_index == Some(inst.addr_ifindex)
        && address_mac == Some(inst.addr_mac);
    if same_links
        && (next == Some(inst.primary) || (next.is_none() && inst.primary.is_unspecified()))
        && inst.fsm.state() != wren_vrrp::State::Initialize
    {
        // networkd can remove an address during an otherwise unchanged link
        // reconciliation. A master must repair ownership, rather than keep
        // advertising forever with no reachable VIP.
        if inst.fsm.state() == wren_vrrp::State::Master
            && present
                .on(&inst.addr_ifname)
                .is_some_and(|present| inst.addresses.iter().any(|vip| !present.contains(vip)))
        {
            apply_actions(inst, vec![Action::AssumeVip]).await;
        }
        return;
    }
    info!(vrid = inst.fsm.vrid(), interface = %inst.ifname, primary = ?next,
        "VRRP interface address changed; restarting election");
    let actions = inst.fsm.on_shutdown();
    apply_actions(inst, actions).await;
    if election_index.is_some_and(|index| index != inst.ifindex) {
        let (index, socket) = match open_vrrp_socket(&inst.ifname, inst.ipv6)
            .and_then(|(index, socket)| Ok((index, UdpSocket::from_std(socket)?)))
        {
            Ok(value) => value,
            Err(error) => {
                warn!(vrid = inst.fsm.vrid(), %error, "reopening VRRP socket; election remains inactive");
                return;
            }
        };
        let socket = Arc::new(socket);
        inst.reader.abort();
        let reader_socket = socket.clone();
        let tx = adv_tx.clone();
        let vrid = inst.fsm.vrid();
        let ipv6 = inst.ipv6;
        let addresses = inst.addresses.clone();
        inst.reader = tokio::spawn(async move {
            read_loop(idx, index, reader_socket, vrid, addresses, ipv6, tx).await
        });
        inst.sock = socket;
        inst.ifindex = index;
    }
    inst.addr_ifindex = address_index.unwrap_or(0);
    inst.addr_mac = address_mac.unwrap_or([0; 6]);
    inst.primary = next.unwrap_or(if inst.ipv6 {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    } else {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    });
    inst.fsm.set_local_primary(inst.primary);
    if next.is_some() {
        let actions = inst.fsm.on_startup();
        apply_actions(inst, actions).await;
    }
}

/// Re-evaluate this instance's tracked interfaces and adjust its effective
/// priority: while any tracked interface is down, subtract `priority_decrement`
/// (clamped to at least 1). A change is pushed into the FSM, which re-advertises
/// if it is master so a healthier peer can preempt.
async fn poll_tracking(inst: &mut Instance) {
    if inst.track_interfaces.is_empty() {
        return;
    }
    let any_down = inst.track_interfaces.iter().any(|i| !iface_running(i));
    if any_down != inst.tracked_down {
        inst.tracked_down = any_down;
        info!(
            vrid = inst.fsm.vrid(),
            interface = %inst.ifname,
            tracked_down = any_down,
            "VRRP tracked-interface state changed",
        );
    }
    let effective = if any_down {
        inst.base_priority
            .saturating_sub(inst.priority_decrement)
            .max(1)
    } else {
        inst.base_priority
    };
    let actions = inst.fsm.set_priority(effective);
    apply_actions(inst, actions).await;
}

/// The VRRP multicast destination for this instance's family.
fn mcast(ipv6: bool) -> IpAddr {
    if ipv6 {
        IpAddr::V6(MCAST_V6)
    } else {
        IpAddr::V4(MCAST_V4)
    }
}

/// Build and multicast one advertisement with the given priority.
async fn send_advert(inst: &Instance, priority: u8) {
    let dst_ip = mcast(inst.ipv6);
    let adv = Advertisement {
        vrid: inst.fsm.vrid(),
        priority,
        max_adver_int_cs: inst.fsm.advert_int_cs(),
        addresses: inst.addresses.clone(),
    };
    let bytes = adv.encode(inst.primary, dst_ip);
    let dst = match dst_ip {
        IpAddr::V4(a) => SocketAddr::V4(SocketAddrV4::new(a, 0)),
        IpAddr::V6(a) => SocketAddr::V6(SocketAddrV6::new(a, 0, 0, inst.ifindex)),
    };
    if let Err(e) = inst.sock.send_to(&bytes, dst).await {
        warn!(vrid = inst.fsm.vrid(), error = %e, "sending VRRP advertisement");
    }
}

/// Assume the virtual IP(s): add each to the interface and announce it (gratuitous
/// ARP for IPv4, unsolicited neighbor advertisement for IPv6).
fn assume_vip(inst: &Instance) -> Result<()> {
    info!(
        vrid = inst.fsm.vrid(),
        interface = %inst.ifname,
        address_interface = %inst.addr_ifname,
        "becoming MASTER — assuming virtual IP(s)",
    );
    for vip in &inst.addresses {
        wren_netlink::add_virtual_address(&inst.addr_ifname, *vip, inst.prefix_len)
            .with_context(|| format!("assigning virtual IP {vip} on {}", inst.addr_ifname))?;
        debug!(%vip, "virtual IP assigned");
    }
    announce_vips(inst);
    Ok(())
}

fn announce_vips(inst: &Instance) {
    for vip in &inst.addresses {
        // Announced where it is reachable, with that link's own MAC: a host on
        // the served segment must learn the address against a MAC it can send
        // to, which is not the election link's.
        let announced = match vip {
            IpAddr::V4(v4) => send_gratuitous_arp(inst.addr_ifindex, inst.addr_mac, *v4),
            IpAddr::V6(v6) => send_unsolicited_na(inst.addr_ifindex, inst.addr_mac, *v6),
        };
        if let Err(e) = announced {
            debug!(%vip, error = %e, "virtual-IP announcement failed (best-effort)");
        }
    }
}

/// Release the virtual IP(s): remove each from the interface.
fn release_vip(inst: &Instance) {
    info!(
        vrid = inst.fsm.vrid(),
        interface = %inst.ifname,
        address_interface = %inst.addr_ifname,
        "becoming BACKUP — releasing virtual IP(s)",
    );
    for vip in &inst.addresses {
        // A delete of an address we never held (or already lost) is harmless.
        if let Err(e) = wren_netlink::del_address(&inst.addr_ifname, *vip, inst.prefix_len) {
            debug!(%vip, error = %e, "releasing virtual IP (may already be gone)");
        }
    }
}

/// Convert centiseconds to a `Duration`.
fn cs_to_dur(cs: u16) -> Duration {
    Duration::from_millis(cs as u64 * 10)
}

/// Render `show vrrp` as an aligned table. The virtual routers in `waiting` have no
/// interface yet.
fn render_instances<'a>(
    instances: &[Instance],
    waiting: impl Iterator<Item = &'a InstanceConfig>,
) -> String {
    let mut rows: Vec<String> = instances
        .iter()
        .map(|inst| {
            let master = inst.fsm.master_addr().map(|a| a.to_string());
            render_row(
                inst.fsm.vrid(),
                &inst.ifname,
                inst.fsm.state(),
                inst.fsm.priority(),
                master.as_deref().unwrap_or("-"),
                &inst.addresses,
            )
        })
        .collect();
    rows.extend(waiting.map(|c| {
        let state = wren_vrrp::State::Initialize;
        render_row(c.vrid, &c.interface, state, c.priority, "-", &c.addresses)
    }));
    if rows.is_empty() {
        return "no vrrp instances\n".to_string();
    }
    let header = format!(
        "{:<5} {:<10} {:<11} {:>8}  {:<22} virtual-ips\n",
        "vrid", "interface", "state", "priority", "master"
    );
    header + &rows.concat()
}

fn render_row(
    vrid: u8,
    ifname: &str,
    state: wren_vrrp::State,
    priority: u8,
    master: &str,
    addresses: &[IpAddr],
) -> String {
    let vips: Vec<String> = addresses.iter().map(|a| a.to_string()).collect();
    format!(
        "{vrid:<5} {ifname:<10} {:<11} {priority:>8}  {master:<22} {}\n",
        state.name(),
        vips.join(", "),
    )
}

/// Read, validate and forward advertisements for one instance to the central loop.
async fn read_loop(
    idx: usize,
    ifindex: u32,
    sock: Arc<UdpSocket>,
    vrid: u8,
    addresses: Vec<IpAddr>,
    ipv6: bool,
    tx: mpsc::Sender<AdvIn>,
) {
    let mut buf = [0u8; 1500];
    let dst = mcast(ipv6);
    loop {
        let (n, peer) = match sock.recv_from(&mut buf).await {
            Ok(x) => x,
            Err(e) => {
                debug!(error = %e, "VRRP recv");
                continue;
            }
        };
        let src = peer.ip();
        // An IPv4 raw socket delivers the IP header (skip it by IHL); an IPv6 raw
        // socket delivers the VRRP message directly.
        let payload = if ipv6 {
            &buf[..n]
        } else {
            match ipv4_payload(&buf[..n]) {
                Some(p) => p,
                None => continue,
            }
        };
        // Verify-then-decode in one step: `decode_verified` makes the pseudo-header
        // checksum a precondition of obtaining an Advertisement, so a spoofed advert
        // can never be acted on (a wrong checksum surfaces as DecodeError::Checksum).
        let adv = match Advertisement::decode_verified(payload, ipv6, src, dst) {
            Ok(a) => a,
            Err(e) => {
                debug!(%src, error = %e, "rejected VRRP advertisement");
                continue;
            }
        };
        if adv.vrid != vrid || !same_virtual_addresses(&addresses, &adv.addresses) {
            continue; // a different virtual router on the same link
        }
        if tx
            .send(AdvIn {
                idx,
                ifindex,
                priority: adv.priority,
                adver_int_cs: adv.max_adver_int_cs,
                src,
            })
            .await
            .is_err()
        {
            return; // central loop gone
        }
    }
}

/// Address ordering is not significant, but duplicates must never make a
/// different router's set look like ours.
fn same_virtual_addresses(expected: &[IpAddr], received: &[IpAddr]) -> bool {
    expected.len() == received.len()
        && expected.iter().all(|address| received.contains(address))
        && received.iter().all(|address| expected.contains(address))
        && received
            .iter()
            .collect::<std::collections::HashSet<_>>()
            .len()
            == received.len()
}

/// Return the payload of a raw IPv4 datagram (skip the IP header by its IHL).
fn ipv4_payload(buf: &[u8]) -> Option<&[u8]> {
    if buf.is_empty() || (buf[0] >> 4) != 4 {
        return None;
    }
    let ihl = (buf[0] & 0x0f) as usize * 4;
    if ihl < 20 || buf.len() < ihl {
        return None;
    }
    Some(&buf[ihl..])
}

/// The kernel's index for a link, or `None` if it does not exist right now.
fn iface_index(ifname: &str) -> Option<u32> {
    let cname = std::ffi::CString::new(ifname).ok()?;
    // SAFETY: `cname` is valid for the duration of the call.
    let idx = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    (idx != 0).then_some(idx)
}

/// Open a raw `IPPROTO_VRRP` socket bound to `ifname`, joined to the VRRP multicast
/// group (`224.0.0.18` / `ff02::12`) with the egress interface and TTL/hop-limit
/// 255 set. Needs `CAP_NET_RAW`.
fn open_vrrp_socket(ifname: &str, ipv6: bool) -> Result<(u32, std::net::UdpSocket)> {
    let cname = std::ffi::CString::new(ifname).context("interface name has an interior NUL")?;
    // SAFETY: `cname` is valid for the duration of the call.
    let ifindex = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    if ifindex == 0 {
        anyhow::bail!("interface {ifname:?} not found");
    }
    let family = if ipv6 { libc::AF_INET6 } else { libc::AF_INET };
    // SAFETY: a raw socket; the fd is taken into ownership immediately below.
    let fd = unsafe {
        libc::socket(
            family,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            VRRP_PROTO,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error())
            .context("socket(SOCK_RAW, 112) — needs CAP_NET_RAW");
    }
    // SAFETY: `fd` was just returned by socket() and is owned by nobody else.
    let sock = unsafe { std::net::UdpSocket::from_raw_fd(fd) };

    // IPv6 raw recv_from omits the IP header. Filter against the skb's network
    // header in the kernel, so both families require exactly 255 hops before
    // any advertisement can enter the election. IP[V6]_MIN* options alone do
    // not enforce this on Linux raw sockets.
    let mut filter = [
        libc::sock_filter {
            code: 0x30,
            jt: 0,
            jf: 0,
            k: (-0x100000i32 + if ipv6 { 7 } else { 8 }) as u32,
        }, // ld byte [SKF_NET_OFF + hop offset]
        libc::sock_filter {
            code: 0x15,
            jt: 0,
            jf: 1,
            k: VRRP_TTL as u32,
        }, // jeq 255
        libc::sock_filter {
            code: 0x06,
            jt: 0,
            jf: 0,
            k: u32::MAX,
        },
        libc::sock_filter {
            code: 0x06,
            jt: 0,
            jf: 0,
            k: 0,
        },
    ];
    let program = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_mut_ptr(),
    };
    setsockopt_struct(fd, libc::SOL_SOCKET, libc::SO_ATTACH_FILTER, &program)
        .context("requiring VRRP TTL/hop-limit 255")?;

    bind_to_device(fd, ifname)?;
    if ipv6 {
        // SAFETY: ipv6_mreq is plain POD; we set the group and interface index.
        let mut mreq: libc::ipv6_mreq = unsafe { mem::zeroed() };
        mreq.ipv6mr_multiaddr.s6_addr = MCAST_V6.octets();
        mreq.ipv6mr_interface = ifindex;
        setsockopt_struct(fd, libc::IPPROTO_IPV6, libc::IPV6_ADD_MEMBERSHIP, &mreq)
            .context("IPV6_ADD_MEMBERSHIP ff02::12")?;
        setsockopt_int(
            fd,
            libc::IPPROTO_IPV6,
            libc::IPV6_MULTICAST_IF,
            ifindex as i32,
        )
        .context("IPV6_MULTICAST_IF")?;
        setsockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_LOOP, 0)?;
        setsockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_HOPS, VRRP_TTL)?;
        setsockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS, VRRP_TTL)?;
    } else {
        // SAFETY: ip_mreqn is plain POD; we set the group and interface index.
        let mut mreq: libc::ip_mreqn = unsafe { mem::zeroed() };
        mreq.imr_multiaddr.s_addr = u32::from(MCAST_V4).to_be();
        mreq.imr_ifindex = ifindex as libc::c_int;
        setsockopt_struct(fd, libc::IPPROTO_IP, libc::IP_ADD_MEMBERSHIP, &mreq)
            .context("IP_ADD_MEMBERSHIP 224.0.0.18")?;
        // SAFETY: ip_mreqn is plain POD; only the interface index matters here.
        let mut ifreq: libc::ip_mreqn = unsafe { mem::zeroed() };
        ifreq.imr_ifindex = ifindex as libc::c_int;
        setsockopt_struct(fd, libc::IPPROTO_IP, libc::IP_MULTICAST_IF, &ifreq)
            .context("IP_MULTICAST_IF")?;
        setsockopt_int(fd, libc::IPPROTO_IP, libc::IP_MULTICAST_LOOP, 0)?;
        setsockopt_int(fd, libc::IPPROTO_IP, libc::IP_MULTICAST_TTL, VRRP_TTL)?;
        setsockopt_int(fd, libc::IPPROTO_IP, libc::IP_TTL, VRRP_TTL)?;
    }

    Ok((ifindex, sock))
}

/// `SO_BINDTODEVICE ifname` on `fd`.
fn bind_to_device(fd: i32, ifname: &str) -> Result<()> {
    // SAFETY: `ifname` bytes + length describe a valid optval buffer.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            ifname.as_ptr() as *const c_void,
            ifname.len() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("SO_BINDTODEVICE {ifname:?}"));
    }
    Ok(())
}

/// The primary address of `ifname` for the family: the first global IPv4, or the
/// interface's IPv6 link-local (the source VRRPv3 uses for IPv6 advertisements).
fn iface_primary(ifname: &str, ipv6: bool, virtual_addresses: &[IpAddr]) -> Option<IpAddr> {
    primary_among(&iface_addresses(ifname)?, ipv6, virtual_addresses)
}

fn primary_among(present: &[IpAddr], ipv6: bool, virtual_addresses: &[IpAddr]) -> Option<IpAddr> {
    let mut present = present.iter().copied();
    present.find(|ip| eligible_primary(*ip, ipv6, virtual_addresses))
}

/// The addresses of the interfaces in one round over all virtual routers, which reads
/// those of each interface once.
#[derive(Default)]
struct Present(HashMap<String, Option<Vec<IpAddr>>>);

impl Present {
    /// `None` if they could not be read.
    fn on(&mut self, ifname: &str) -> Option<&[IpAddr]> {
        if !self.0.contains_key(ifname) {
            self.0.insert(ifname.into(), iface_addresses(ifname));
        }
        self.0[ifname].as_deref()
    }
}

/// The addresses `ifname` has now. They are listed each time: the kernel listener would tell
/// us of an address that we have just added or removed ourselves only later.
fn iface_addresses(ifname: &str) -> Option<Vec<IpAddr>> {
    let found = wren_netlink::addresses_on(iface_index(ifname)?).ok()?;
    Some(found.into_iter().map(|a| a.addr).collect())
}

/// Only a real interface address can identify this router in an election.
fn eligible_primary(ip: IpAddr, ipv6: bool, virtual_addresses: &[IpAddr]) -> bool {
    if virtual_addresses.contains(&ip) {
        return false;
    }
    match ip {
        IpAddr::V4(ip) => {
            !ipv6
                && !ip.is_loopback()
                && !ip.is_unspecified()
                && !ip.is_multicast()
                && !ip.is_broadcast()
        }
        IpAddr::V6(ip) => ipv6 && (ip.segments()[0] & 0xffc0) == 0xfe80,
    }
}

/// Read the MAC of `ifname` via the namespace-aware `SIOCGIFHWADDR` ioctl.
fn read_mac(ifname: &str) -> Option<[u8; 6]> {
    const SIOCGIFHWADDR: libc::c_ulong = 0x8927;
    let name = ifname.as_bytes();
    if name.len() >= libc::IF_NAMESIZE {
        return None;
    }
    // SAFETY: a plain datagram socket to carry the ioctl; closed below.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return None;
    }
    let mut ifr = [0u8; 40];
    ifr[..name.len()].copy_from_slice(name);
    // SAFETY: `ifr` is a 40-byte `ifreq` buffer; SIOCGIFHWADDR fills it in place.
    let rc = unsafe { libc::ioctl(fd, SIOCGIFHWADDR, ifr.as_mut_ptr()) };
    let mac = if rc == 0 {
        let mut m = [0u8; 6];
        m.copy_from_slice(&ifr[18..24]); // 16 (name) + 2 (sa_family) → sa_data
        Some(m)
    } else {
        None
    };
    // SAFETY: closing the fd we opened.
    unsafe { libc::close(fd) };
    mac
}

/// Whether `ifname` is operationally up (`IFF_UP` && `IFF_RUNNING`), via the
/// namespace-aware `SIOCGIFFLAGS` ioctl. A missing or unreadable interface counts
/// as down.
fn iface_running(ifname: &str) -> bool {
    const SIOCGIFFLAGS: libc::c_ulong = 0x8913;
    const IFF_UP: u16 = 0x1;
    const IFF_RUNNING: u16 = 0x40;
    let name = ifname.as_bytes();
    if name.len() >= libc::IF_NAMESIZE {
        return false;
    }
    // SAFETY: a plain datagram socket to carry the ioctl; closed below.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return false;
    }
    let mut ifr = [0u8; 40];
    ifr[..name.len()].copy_from_slice(name);
    // SAFETY: `ifr` is a 40-byte `ifreq` buffer; SIOCGIFFLAGS fills the flags field.
    let rc = unsafe { libc::ioctl(fd, SIOCGIFFLAGS, ifr.as_mut_ptr()) };
    let up = if rc == 0 {
        let flags = u16::from_ne_bytes([ifr[16], ifr[17]]); // ifr_flags after the 16-byte name
        (flags & IFF_UP) != 0 && (flags & IFF_RUNNING) != 0
    } else {
        false
    };
    // SAFETY: closing the fd we opened.
    unsafe { libc::close(fd) };
    up
}

/// Broadcast a gratuitous ARP for `vip` from `mac`, so switches and hosts relearn
/// the virtual IP at this router after a failover. Best-effort.
fn send_gratuitous_arp(ifindex: u32, mac: [u8; 6], vip: Ipv4Addr) -> io::Result<()> {
    // SAFETY: an AF_PACKET datagram socket for ARP; closed below.
    let fd = unsafe {
        libc::socket(
            libc::AF_PACKET,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
            (ETH_P_ARP.to_be()) as i32,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }

    // ARP payload: a "request" for our own IP (the canonical gratuitous ARP).
    let mut arp = [0u8; 28];
    arp[0..2].copy_from_slice(&1u16.to_be_bytes()); // htype: Ethernet
    arp[2..4].copy_from_slice(&0x0800u16.to_be_bytes()); // ptype: IPv4
    arp[4] = 6; // hlen
    arp[5] = 4; // plen
    arp[6..8].copy_from_slice(&1u16.to_be_bytes()); // oper: request
    arp[8..14].copy_from_slice(&mac); // sender hardware address
    arp[14..18].copy_from_slice(&vip.octets()); // sender protocol address
                                                // target hardware address left zero; target protocol address = our VIP.
    arp[24..28].copy_from_slice(&vip.octets());

    // Destination: the broadcast MAC, via sockaddr_ll.
    let mut sll: libc::sockaddr_ll = unsafe { mem::zeroed() };
    sll.sll_family = libc::AF_PACKET as u16;
    sll.sll_protocol = ETH_P_ARP.to_be();
    sll.sll_ifindex = ifindex as i32;
    sll.sll_halen = 6;
    sll.sll_addr[..6].copy_from_slice(&[0xff; 6]);

    let rc = sendto_sockaddr(
        fd,
        &arp,
        &sll as *const _ as *const libc::sockaddr,
        mem::size_of::<libc::sockaddr_ll>(),
    );
    // SAFETY: closing the fd we opened.
    unsafe { libc::close(fd) };
    rc
}

/// Send an unsolicited ICMPv6 neighbor advertisement for `vip` to the all-nodes
/// group, so IPv6 hosts relearn the virtual IP at this router. Best-effort. The
/// kernel computes the ICMPv6 checksum for a raw IPPROTO_ICMPV6 socket.
fn send_unsolicited_na(ifindex: u32, mac: [u8; 6], vip: Ipv6Addr) -> io::Result<()> {
    // SAFETY: a raw ICMPv6 socket; closed below.
    let fd = unsafe {
        libc::socket(
            libc::AF_INET6,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::IPPROTO_ICMPV6,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // NDP requires a hop limit of 255; pin egress to the interface.
    let _ = setsockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_HOPS, VRRP_TTL);
    let _ = setsockopt_int(
        fd,
        libc::IPPROTO_IPV6,
        libc::IPV6_MULTICAST_IF,
        ifindex as i32,
    );

    // Neighbor Advertisement (RFC 4861 §4.4): override flag set, target = the VIP,
    // with a Target Link-Layer Address option carrying our MAC.
    let mut na = [0u8; 32];
    na[0] = 136; // type: Neighbor Advertisement
    na[1] = 0; // code; na[2..4] checksum left zero (kernel fills)
    na[4] = 0x20; // flags: Override
    na[8..24].copy_from_slice(&vip.octets()); // target address
    na[24] = 2; // option: Target Link-Layer Address
    na[25] = 1; // length in 8-octet units
    na[26..32].copy_from_slice(&mac);

    // Destination: ff02::1 (all nodes) on this interface.
    let mut sa: libc::sockaddr_in6 = unsafe { mem::zeroed() };
    sa.sin6_family = libc::AF_INET6 as u16;
    sa.sin6_addr.s6_addr = ALL_NODES_V6.octets();
    sa.sin6_scope_id = ifindex;

    let rc = sendto_sockaddr(
        fd,
        &na,
        &sa as *const _ as *const libc::sockaddr,
        mem::size_of::<libc::sockaddr_in6>(),
    );
    // SAFETY: closing the fd we opened.
    unsafe { libc::close(fd) };
    rc
}

/// `sendto(fd, buf, 0, addr, addrlen)`, mapping a negative return to an error.
fn sendto_sockaddr(
    fd: i32,
    buf: &[u8],
    addr: *const libc::sockaddr,
    addrlen: usize,
) -> io::Result<()> {
    // SAFETY: `buf` and `addr` are valid for the call; `addrlen` matches the struct.
    let sent = unsafe {
        libc::sendto(
            fd,
            buf.as_ptr() as *const c_void,
            buf.len(),
            0,
            addr,
            addrlen as libc::socklen_t,
        )
    };
    if sent < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Parse a control command into a [`VrrpQuery`]: `show vrrp` (the only view).
pub fn parse_vrrp_query(line: &str) -> Option<VrrpQuery> {
    let mut tokens = line.split_whitespace();
    if tokens.next()? != "show" || tokens.next()? != "vrrp" {
        return None;
    }
    match tokens.next() {
        None | Some("instances") | Some("instance") => {
            if tokens.next().is_some() {
                return None;
            }
            Some(VrrpQuery::Instances)
        }
        Some(_) => None,
    }
}

#[cfg(test)]
mod tests {
    /// The election goes on if the kernel cannot list the addresses for once. It ends when
    /// the address is known to be gone.
    #[tokio::test]
    async fn addresses_that_cannot_be_read_do_not_end_the_election() {
        let cfg = InstanceConfig {
            interface: "lo".into(),
            vrid: 7,
            priority: 100,
            advert_int_cs: 100,
            preempt: true,
            addresses: vec!["192.0.2.100".parse().unwrap()],
            address_interface: "lo".into(),
            prefix_len: 24,
            track_interfaces: Vec::new(),
            priority_decrement: 0,
        };
        let index = iface_index("lo").unwrap();
        let (adv_tx, _adv_rx) = mpsc::channel(1);
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // It has no address that identifies this router, so it does not start yet.
        let mut inst = start_instance(0, cfg, index, socket, &adv_tx).await;
        assert_eq!(inst.fsm.state(), wren_vrrp::State::Initialize);
        inst.primary = "192.0.2.1".parse().unwrap();
        inst.fsm.set_local_primary(inst.primary);
        let actions = inst.fsm.on_startup();
        apply_actions(&mut inst, actions).await;
        let read = |found| Present([("lo".to_string(), found)].into());

        for (found, state) in [
            (Some(vec![inst.primary]), wren_vrrp::State::Backup),
            (None, wren_vrrp::State::Backup),
            (Some(Vec::new()), wren_vrrp::State::Initialize),
        ] {
            poll_primary(&mut inst, 0, &adv_tx, &mut read(found)).await;
            assert_eq!(inst.fsm.state(), state);
        }
    }

    #[test]
    fn an_ineligible_request_still_says_whether_state_is_held() {
        let held = |agent: Option<wren_ha::Agent>, now| {
            held_state_term(wren_ha::Mode::Witness, agent.as_ref(), now)
        };
        let agent = wren_ha::Agent {
            eligible: false, // a data interface is missing
            updated_ns: 1_000,
            ready_term: 5,
            ..Default::default()
        };
        assert_eq!(held(Some(agent.clone()), 1_001), 5);
        // Nothing is claimed for an Agent that stopped reporting, or none.
        assert_eq!(held(Some(agent.clone()), 1_001 + wren_ha::FRESH_NS), 0);
        assert_eq!(held(None, 1_001), 0);
        // The two-node election keeps its own view of an ineligible peer.
        assert_eq!(
            held_state_term(wren_ha::Mode::TwoNode, Some(&agent), 1_001),
            0
        );
    }

    #[test]
    fn a_request_carries_only_a_fresh_eligible_agent() {
        let updated_ns = 1_000_000_000;
        let agent = wren_ha::Agent {
            eligible: true,
            updated_ns,
            agent_boot: [9; 16],
            ready_term: 7,
            ..Default::default()
        };
        for (observed, expected) in [
            (updated_ns + wren_ha::FRESH_NS, true),
            (updated_ns + wren_ha::FRESH_NS + 1, false),
            (updated_ns - 1, false),
        ] {
            assert_eq!(
                request_agent(Some(agent.clone()), observed).is_some(),
                expected,
                "observed at {observed}"
            );
        }
        let mut ineligible = agent.clone();
        ineligible.eligible = false;
        assert!(request_agent(Some(ineligible), updated_ns).is_none());
        assert!(request_agent(None, updated_ns).is_none());
    }

    fn holding(deadline_ns: u64) -> wren_ha::Role {
        wren_ha::Role {
            node: 2,
            coordinator_boot: [5; 16],
            authority: wren_ha::Authority {
                term: 8,
                owner: 2,
                boot: [5; 16],
                policy: [3; 32],
            },
            deadline_ns,
            ..Default::default()
        }
    }

    fn announce_view<'a>(
        role: &'a wren_ha::Role,
        agent: Option<&'a wren_ha::Agent>,
    ) -> AnnounceView<'a> {
        AnnounceView {
            role,
            node: 2,
            boot: [5; 16],
            now: 2_000_000_000,
            healthy: true,
            cooldowns_clear: true,
            owns_vips: true,
            agent,
            announced_term: 7,
        }
    }

    /// The first announcement of a term goes out before the tick's exchange
    /// once the Agent acknowledges the term, and only while this member holds
    /// an unexpired lease for it, owns the VIPs and is healthy.
    #[test]
    fn a_term_is_announced_once_its_agent_acknowledges_it_under_a_live_lease() {
        let mut role = holding(2_100_000_000);
        role.vips_ready = true;
        let acknowledged = wren_ha::Agent {
            forwarding_term: 8,
            ..Default::default()
        };
        assert!(announce_before_exchange(&announce_view(
            &role,
            Some(&acknowledged)
        )));
        let refused = |view: AnnounceView, why: &str| {
            assert!(!announce_before_exchange(&view), "announced with {why}");
        };
        refused(
            AnnounceView {
                owns_vips: false,
                ..announce_view(&role, Some(&acknowledged))
            },
            "no VIPs owned",
        );
        refused(
            AnnounceView {
                node: 1,
                ..announce_view(&role, Some(&acknowledged))
            },
            "another owner",
        );
        refused(
            AnnounceView {
                boot: [6; 16],
                ..announce_view(&role, Some(&acknowledged))
            },
            "an older boot",
        );
        refused(
            AnnounceView {
                now: 2_100_000_000,
                ..announce_view(&role, Some(&acknowledged))
            },
            "the lease ending now",
        );
        refused(
            AnnounceView {
                healthy: false,
                ..announce_view(&role, Some(&acknowledged))
            },
            "unhealthy links",
        );
        refused(
            AnnounceView {
                cooldowns_clear: false,
                ..announce_view(&role, Some(&acknowledged))
            },
            "a cooldown",
        );
        refused(announce_view(&role, None), "no fresh Agent");
        let previous = wren_ha::Agent {
            forwarding_term: 7,
            ..Default::default()
        };
        refused(
            announce_view(&role, Some(&previous)),
            "the Agent on the previous term",
        );
        refused(
            AnnounceView {
                announced_term: 8,
                ..announce_view(&role, Some(&acknowledged))
            },
            "the term already announced",
        );
        let mut not_ready = role.clone();
        not_ready.vips_ready = false;
        refused(
            announce_view(&not_ready, Some(&acknowledged)),
            "the VIPs not ready",
        );
    }

    /// The VPN promote starts once per term, whichever path reaches it first
    /// (before the exchange with the early announcement, or after it).
    #[test]
    fn the_vpn_promote_starts_once_per_term() {
        let config = wren_ha::Config {
            cluster: "test".into(),
            node: 2,
            mode: wren_ha::Mode::Witness,
            witness: None,
            two_node: None,
            secret: "test".into(),
            priority: 100,
            preempt: false,
            wireguard: Vec::new(),
            wireguard_policy: String::new(),
            lease_ms: 250,
            io_ms: 80,
        };
        let mut role = holding(2_100_000_000);
        let (mut rekey, mut rekey_term) = (RekeyTask::default(), 0);
        start_vpn_promote(&config, &mut role, &mut rekey, &mut rekey_term);
        assert!(role.vpn_ready && rekey_term == 8);
        role.vpn_ready = false;
        start_vpn_promote(&config, &mut role, &mut rekey, &mut rekey_term);
        assert!(!role.vpn_ready, "the promote ran twice for one term");
    }

    /// An early announcement does not keep the VIPs: the decision after the
    /// exchange still releases them when that exchange lost the authority or
    /// the lease ran out.
    #[test]
    fn an_early_announcement_still_releases_when_the_exchange_loses_authority() {
        let mut role = holding(2_100_000_000);
        role.vips_ready = true;
        let acknowledged = wren_ha::Agent {
            forwarding_term: 8,
            ..Default::default()
        };
        assert!(announce_before_exchange(&announce_view(
            &role,
            Some(&acknowledged)
        )));
        let decision = HaDecisionObservation {
            healthy: true,
            healthy_after: true,
            now: 2_050_000_000,
        };
        let mut lost = role.clone();
        lost.authority.owner = 1;
        assert!(
            !holds_vips(&decision, true, &lost, 2, [5; 16]),
            "kept the VIPs of a lost term"
        );
        let expired = HaDecisionObservation {
            now: 2_100_000_000,
            ..decision
        };
        assert!(
            !holds_vips(&expired, true, &role, 2, [5; 16]),
            "kept the VIPs past the lease"
        );
    }

    /// The lease, not a second look at the Agent, decides whether this member
    /// holds its VIPs. Before, an Agent report judged after the exchange (a
    /// 100 ms heartbeat against an exchange of up to 80 ms) withdrew healthy
    /// owners right after promotion; a fresh request, a slow exchange and a
    /// late report now keep the VIPs for as long as the lease runs.
    #[test]
    fn holding_the_vips_follows_the_lease() {
        let boot = [5; 16];
        // The request went out with a fresh report at `asked`; the exchange
        // took 80 ms; the Agent's next report is late. Nothing here reads it.
        let asked = 2_000_000_000;
        let deadline = asked + 230_000_000;
        let decision = |now: u64, healthy: bool| HaDecisionObservation {
            healthy,
            healthy_after: healthy,
            now,
        };
        let slow = decision(asked + 80_000_000 + wren_ha::FRESH_NS, true);
        assert!(holds_vips(&slow, true, &holding(deadline), 2, boot));
        // The lease ends the holding: at the deadline and after it.
        for now in [deadline, deadline + 1] {
            assert!(
                !holds_vips(&decision(now, true), true, &holding(deadline), 2, boot),
                "held the VIPs at {now} with the lease ending at {deadline}"
            );
        }
        // Unhealthy links, a cooldown, another owner or an older boot.
        assert!(!holds_vips(
            &decision(asked, false),
            true,
            &holding(deadline),
            2,
            boot
        ));
        assert!(!holds_vips(&slow, false, &holding(deadline), 2, boot));
        assert!(!holds_vips(&slow, true, &holding(deadline), 1, boot));
        assert!(!holds_vips(&slow, true, &holding(deadline), 2, [6; 16]));
    }

    /// A stale Agent cannot renew: its request carries no Agent and is
    /// ineligible. The witness then refuses the renewal (wren-ha
    /// `an_ineligible_owner_request_is_not_renewed`) and the running lease is
    /// left to end. The two-node election refuses too and offers the running
    /// lease back (`an_ineligible_owner_keeps_its_lease_until_it_ends`); this
    /// member adopts whatever a two-node step offers, which is 0 only when
    /// the election fences it.
    #[test]
    fn a_stale_agent_makes_the_request_ineligible_and_stops_renewal() {
        let updated_ns = 1_000_000_000;
        let last_fresh = wren_ha::Agent {
            eligible: true,
            updated_ns,
            ..Default::default()
        };
        let stale_at = updated_ns + wren_ha::FRESH_NS + 1;
        let agent = request_agent(Some(last_fresh), stale_at);
        assert!(!request_eligible(true, agent.as_ref(), true));
        let running = 2_000_000_000;
        assert_eq!(
            deadline_after_reply(wren_ha::Mode::Witness, false, true, running, 0),
            running,
            "a refused witness renewal moved the running lease"
        );
        assert_eq!(
            deadline_after_reply(wren_ha::Mode::TwoNode, false, true, running, 0),
            0,
            "a fenced two-node step kept the deadline"
        );
        assert_eq!(
            deadline_after_reply(wren_ha::Mode::TwoNode, false, true, running, running),
            running,
            "a refused two-node step did not keep the lease the election offered back"
        );
        // A grant or a new authority generation takes the offered deadline.
        assert_eq!(
            deadline_after_reply(wren_ha::Mode::Witness, true, true, running, 7),
            7
        );
        assert_eq!(
            deadline_after_reply(wren_ha::Mode::Witness, false, false, running, 7),
            7
        );
    }

    #[test]
    fn a_request_needs_an_agent_healthy_links_and_no_cooldown() {
        let agent = wren_ha::Agent {
            eligible: true,
            ..Default::default()
        };
        assert!(request_eligible(true, Some(&agent), true));
        assert!(
            !request_eligible(true, None, true),
            "a request without an Agent was eligible"
        );
        assert!(!request_eligible(false, Some(&agent), true));
        assert!(!request_eligible(true, Some(&agent), false));
        let now = 1_000;
        assert!(cooldowns_clear(now, now, now));
        assert!(
            !cooldowns_clear(now, now + 1, 0),
            "a running VPN cooldown was clear"
        );
        assert!(
            !cooldowns_clear(now, 0, now + 1),
            "a running VIP cooldown was clear"
        );
    }

    #[test]
    fn the_post_exchange_clock_follows_the_health_probe() {
        let health_finished = std::cell::Cell::new(false);
        let decision = observe_after_exchange(
            true,
            || {
                health_finished.set(true);
                true
            },
            || {
                assert!(
                    health_finished.get(),
                    "clock sampled before the health probe finished"
                );
                7
            },
        );
        assert_eq!(decision.now, 7);
        assert!(decision.healthy);
    }

    #[test]
    fn post_exchange_requires_health_both_before_and_after() {
        for (before, after) in [(true, true), (true, false), (false, true), (false, false)] {
            let decision = observe_after_exchange(before, || after, || 1);
            assert_eq!(decision.healthy, before && after);
            assert_eq!(decision.healthy_after, after);
        }
    }

    #[test]
    fn ha_health_preserves_wireguard_exemption_and_missing_link_fail_closed() {
        let configs = [InstanceConfig {
            interface: "control-only".into(),
            vrid: 1,
            priority: 100,
            advert_int_cs: 100,
            preempt: true,
            addresses: vec!["192.0.2.1".parse().unwrap()],
            address_interface: "eth1".into(),
            prefix_len: 24,
            track_interfaces: vec!["uplink".into(), "sync".into()],
            priority_decrement: 20,
        }];
        for (running, indexed, mac, tracks, wg, expected) in [
            (true, true, true, true, false, true),
            (true, true, false, true, false, false),
            (true, true, false, true, true, true),
            (false, true, false, true, true, false),
            (true, false, false, true, true, false),
            (true, true, true, false, false, false),
            (true, true, false, false, true, false),
        ] {
            let wireguard = if wg { vec!["eth1".into()] } else { vec![] };
            assert_eq!(
                ha_interfaces_healthy_with(
                    &configs,
                    &wireguard,
                    |name| match name {
                        "eth1" => running,
                        "uplink" => true,
                        "sync" => tracks,
                        other => panic!("unexpected health probe: {other}"),
                    },
                    |name| {
                        assert_eq!(name, "eth1");
                        indexed
                    },
                    |name| {
                        assert_eq!(name, "eth1");
                        mac
                    },
                ),
                expected
            );
        }
    }

    #[test]
    fn agent_published_during_read_is_checked_against_completion_clock() {
        let read_started_ns = 286_243_938_949;
        let published_ns = 286_245_574_911;
        let read_completed_ns = 286_247_719_877;
        let read_done = std::cell::Cell::new(false);
        let (agent, observed_ns) = read_then_timestamp_agent(
            || {
                read_done.set(true);
                Some(wren_ha::Agent {
                    updated_ns: published_ns,
                    eligible: true,
                    ..Default::default()
                })
            },
            || {
                assert!(
                    read_done.get(),
                    "freshness clock sampled before read completed"
                );
                read_completed_ns
            },
        );
        assert_eq!(observed_ns, read_completed_ns);
        assert!(!wren_ha::fresh(published_ns, read_started_ns));
        assert!(agent.is_some_and(|a| a.eligible && wren_ha::fresh(a.updated_ns, observed_ns)));
    }

    #[test]
    fn completed_agent_read_preserves_future_stale_and_exact_boundary_checks() {
        let read_started_ns = 1_000_000_000;
        let read_completed_ns = read_started_ns + wren_ha::FRESH_NS + 1;
        for (updated_ns, eligible, expected) in [
            (read_completed_ns + 1, true, false),
            (read_started_ns, true, false), // aged past the bound during read
            (read_completed_ns - wren_ha::FRESH_NS, true, true),
            (read_completed_ns, false, false),
        ] {
            let (agent, observed_ns) = read_then_timestamp_agent(
                || {
                    Some(wren_ha::Agent {
                        updated_ns,
                        eligible,
                        ..Default::default()
                    })
                },
                || read_completed_ns,
            );
            assert_eq!(
                agent.is_some_and(|a| a.eligible && wren_ha::fresh(a.updated_ns, observed_ns)),
                expected,
                "updated={updated_ns}, completion={observed_ns}, eligible={eligible}"
            );
        }
        let (missing, observed_ns) = read_then_timestamp_agent(|| None, || read_completed_ns);
        assert!(missing.is_none());
        assert_eq!(observed_ns, read_completed_ns);
    }

    #[tokio::test]
    async fn ha_peer_bind_retries_only_unavailable_address_until_ready() {
        let (_sender, mut shutdown) = tokio::sync::watch::channel(false);
        let mut attempts = 0;
        let started = Instant::now();
        let result = wait_for_peer_bind(&mut shutdown, || {
            attempts += 1;
            std::future::ready(if attempts < 3 {
                Err(
                    anyhow::Error::new(io::Error::from_raw_os_error(libc::EADDRNOTAVAIL))
                        .context("binding configured control address"),
                )
            } else {
                Ok(42)
            })
        })
        .await
        .unwrap();
        assert_eq!(result, Some(42));
        assert_eq!(attempts, 3);
        assert!(started.elapsed() >= Duration::from_millis(200));
    }

    #[tokio::test]
    async fn ha_peer_bind_does_not_hide_port_permission_or_config_errors() {
        for errno in [libc::EADDRINUSE, libc::EACCES, libc::EINVAL] {
            let (_sender, mut shutdown) = tokio::sync::watch::channel(false);
            let mut attempts = 0;
            let error = wait_for_peer_bind::<(), _, _>(&mut shutdown, || {
                attempts += 1;
                std::future::ready(Err(anyhow::Error::new(io::Error::from_raw_os_error(errno))
                    .context("binding configured control address")))
            })
            .await
            .unwrap_err();
            assert_eq!(attempts, 1);
            assert_eq!(
                error.downcast_ref::<io::Error>().unwrap().raw_os_error(),
                Some(errno)
            );
            assert!(format!("{error:#}").contains("binding configured control address"));
        }
    }

    #[tokio::test]
    async fn ha_peer_bind_wait_is_cancelled_without_another_attempt() {
        let (sender, mut shutdown) = tokio::sync::watch::channel(false);
        let stop = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            sender.send(true).unwrap();
        });
        let mut attempts = 0;
        let result = tokio::time::timeout(
            Duration::from_millis(80),
            wait_for_peer_bind::<(), _, _>(&mut shutdown, || {
                attempts += 1;
                std::future::ready(Err(io::Error::from_raw_os_error(libc::EADDRNOTAVAIL).into()))
            }),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(result.is_none());
        assert_eq!(attempts, 1);
        stop.await.unwrap();
    }

    #[tokio::test]
    async fn ha_peer_bind_cancels_inflight_attempt_and_honors_already_stopped() {
        let (sender, mut shutdown) = tokio::sync::watch::channel(false);
        let stop = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            sender.send(true).unwrap();
        });
        let result = tokio::time::timeout(
            Duration::from_millis(80),
            wait_for_peer_bind::<(), _, _>(&mut shutdown, std::future::pending),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(result.is_none());
        stop.await.unwrap();
        assert!(wait_for_peer_bind::<(), _, _>(&mut shutdown, || {
            panic!("shutdown must be checked before attempting a bind");
            #[allow(unreachable_code)]
            std::future::ready(Ok(()))
        })
        .await
        .unwrap()
        .is_none());
    }

    #[tokio::test]
    #[ignore = "requires CAP_NET_RAW and an isolated namespace with loopback up"]
    async fn raw_socket_rejects_routed_advertisements_in_both_families() {
        use std::os::fd::FromRawFd;
        for ipv6 in [false, true] {
            let (_, socket) = super::open_vrrp_socket("lo", ipv6).unwrap();
            let receiver = tokio::net::UdpSocket::from_std(socket).unwrap();
            let family = if ipv6 { libc::AF_INET6 } else { libc::AF_INET };
            let fd = unsafe {
                libc::socket(
                    family,
                    libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                    super::VRRP_PROTO,
                )
            };
            assert!(fd >= 0);
            let sender = unsafe { std::net::UdpSocket::from_raw_fd(fd) };
            let (level, option, destination) = if ipv6 {
                (libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS, "[::1]:0")
            } else {
                (libc::IPPROTO_IP, libc::IP_TTL, "127.0.0.1:0")
            };
            super::setsockopt_int(fd, level, option, 64).unwrap();
            sender
                .send_to(b"routed advertisement", destination)
                .unwrap();
            let mut bytes = [0; 1500];
            assert!(tokio::time::timeout(
                std::time::Duration::from_millis(50),
                receiver.recv_from(&mut bytes)
            )
            .await
            .is_err());
            super::setsockopt_int(fd, level, option, 255).unwrap();
            sender
                .send_to(b"link local advertisement", destination)
                .unwrap();
            let (length, _) = tokio::time::timeout(
                std::time::Duration::from_secs(1),
                receiver.recv_from(&mut bytes),
            )
            .await
            .unwrap()
            .unwrap();
            assert!(bytes[..length].ends_with(b"link local advertisement"));
        }
    }
    #[tokio::test]
    async fn ha_reload_waits_for_old_actor_and_honors_cancellation() {
        let path = std::env::temp_dir().join(format!("wren-ha-reload-{}.lock", std::process::id()));
        let (stop, mut receive) = tokio::sync::watch::channel(false);
        let first = coordinator_lock(&path, &mut receive)
            .await
            .unwrap()
            .unwrap();
        let mut next_stop = receive.clone();
        let next_path = path.clone();
        let next = tokio::spawn(async move { coordinator_lock(&next_path, &mut next_stop).await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            !next.is_finished(),
            "replacement must wait without touching the old actor"
        );
        drop(first);
        let second = tokio::time::timeout(Duration::from_secs(2), next)
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .unwrap();
        stop.send(true).unwrap();
        assert!(coordinator_lock(&path, &mut receive)
            .await
            .unwrap()
            .is_none());
        drop(second);
        std::fs::remove_file(path).unwrap();
    }
    #[tokio::test]
    async fn show_queries_follow_replaced_or_newly_enabled_ha_actors() {
        let (queries, route) = query_broker(4);
        let (respond, answer) = tokio::sync::oneshot::channel();
        queries
            .send(VrrpQueryRequest {
                query: VrrpQuery::Instances,
                respond,
            })
            .await
            .unwrap();
        assert!(answer.await.unwrap().contains("not configured"));
        for generation in [1, 2] {
            let (actor, mut requests) = mpsc::channel::<VrrpQueryRequest>(4);
            route.send_replace(Some(actor));
            let (respond, answer) = tokio::sync::oneshot::channel();
            queries
                .send(VrrpQueryRequest {
                    query: VrrpQuery::Instances,
                    respond,
                })
                .await
                .unwrap();
            requests
                .recv()
                .await
                .unwrap()
                .respond
                .send(generation.to_string())
                .unwrap();
            assert_eq!(answer.await.unwrap(), generation.to_string());
        }
    }
    #[test]
    fn advertisements_must_identify_the_same_virtual_addresses() {
        let a = "192.0.2.1".parse().unwrap();
        let b = "192.0.2.2".parse().unwrap();
        let c = "2001:db8::1".parse().unwrap();
        assert!(super::same_virtual_addresses(&[a, b], &[b, a]));
        assert!(!super::same_virtual_addresses(&[a, b], &[a, a]));
        assert!(!super::same_virtual_addresses(&[a, b], &[a, c]));
        assert!(!super::same_virtual_addresses(&[a, b], &[a]));
    }
    #[test]
    fn neighbor_announcements_retry_refresh_and_stop_on_release() {
        let start = std::time::Instant::now();
        let mut timer = super::AnnouncementTimer::default();
        assert!(!timer.due(start));
        timer.arm(start);
        assert!(!timer.due(start + std::time::Duration::from_millis(99)));
        assert!(timer.due(start + std::time::Duration::from_millis(100)));
        assert!(timer.due(start + std::time::Duration::from_millis(200)));
        assert!(!timer.due(start + std::time::Duration::from_secs(30)));
        assert!(timer.due(start + std::time::Duration::from_millis(30200)));
        // Release must cancel both retries and periodic refresh. A backup must
        // never overwrite the newly elected master's neighbor entry.
        timer.cancel();
        assert!(!timer.due(start + std::time::Duration::from_secs(100)));
        timer.arm(start);
        timer.cancel();
        assert!(!timer.due(start + std::time::Duration::from_millis(100)));
        timer.arm(start);
        assert!(timer.due(start + std::time::Duration::from_millis(100)));
    }
    use super::*;

    #[test]
    fn show_vrrp_names_why_a_standby_cannot_take_over() {
        let now = wren_ha::now_ns();
        let role = wren_ha::Role {
            authority: wren_ha::Authority {
                term: 4,
                owner: 1,
                boot: [1; 16],
                policy: [7; 32],
            },
            ..Default::default()
        };
        let ready = wren_ha::Agent {
            node: 2,
            policy: [7; 32],
            ready_term: 4,
            eligible: true,
            updated_ns: now,
            ..Default::default()
        };
        assert_eq!(standby_unready(Some(&ready), &role, now), None);
        assert_eq!(
            standby_unready(None, &role, now),
            Some("data-plane agent is not reporting")
        );
        let mut committed = ready.clone();
        committed.policy = [9; 32];
        committed.eligible = false;
        committed.ready_term = 0;
        assert_eq!(
            standby_unready(Some(&committed), &role, now),
            Some("policy differs from the owner's; awaiting configuration sync")
        );
        let mut stale = ready.clone();
        stale.eligible = false;
        assert_eq!(
            standby_unready(Some(&stale), &role, now),
            Some("state snapshot is stale")
        );
        let mut cold = ready.clone();
        cold.ready_term = 0;
        assert_eq!(
            standby_unready(Some(&cold), &role, now),
            Some("fresh data-plane agent has no state snapshot yet")
        );
        let mut silent = ready;
        silent.updated_ns = now.saturating_sub(2 * wren_ha::FRESH_NS);
        assert!(standby_unready(Some(&silent), &role, now).is_some());
    }

    #[test]
    fn election_source_excludes_vips_and_unusable_addresses() {
        let vip = "192.0.2.254".parse().unwrap();
        assert!(!eligible_primary(vip, false, &[vip]));
        for ip in ["0.0.0.0", "127.0.0.1", "224.0.0.18", "255.255.255.255"] {
            assert!(!eligible_primary(ip.parse().unwrap(), false, &[]));
        }
        assert!(eligible_primary(
            "192.0.2.10".parse().unwrap(),
            false,
            &[vip]
        ));
        assert!(eligible_primary("fe80::1".parse().unwrap(), true, &[]));
        assert!(!eligible_primary("2001:db8::1".parse().unwrap(), true, &[]));
        assert!(!eligible_primary(
            "fe80::1".parse().unwrap(),
            true,
            &["fe80::1".parse().unwrap()]
        ));
    }

    #[test]
    fn ipv4_payload_skips_the_header_by_ihl() {
        // A minimal 20-byte IPv4 header (IHL 5) followed by two payload bytes.
        let mut pkt = vec![0x45u8]; // version 4, IHL 5
        pkt.extend_from_slice(&[0u8; 19]);
        pkt.extend_from_slice(&[0xaa, 0xbb]);
        assert_eq!(ipv4_payload(&pkt), Some(&[0xaa, 0xbb][..]));
        // A non-IPv4 first nibble is rejected.
        assert_eq!(ipv4_payload(&[0x60]), None);
        // Truncated below the claimed header length.
        assert_eq!(ipv4_payload(&[0x46, 0, 0]), None);
    }

    /// Opens no socket, so it needs no privileges.
    #[tokio::test]
    async fn a_missing_interface_does_not_stop_the_engine() {
        let missing = super::InstanceConfig {
            interface: "no-such-if".into(),
            vrid: 51,
            priority: 200,
            advert_int_cs: 100,
            preempt: true,
            addresses: vec!["192.0.2.254".parse().unwrap()],
            address_interface: "no-such-if".into(),
            prefix_len: 24,
            track_interfaces: Vec::new(),
            priority_decrement: 0,
        };
        let (queries, requests) = tokio::sync::mpsc::channel(1);
        let (stop, stopped) = tokio::sync::watch::channel(false);
        let engine = tokio::spawn(super::run(vec![missing], requests, stopped));

        let (respond, reply) = tokio::sync::oneshot::channel();
        let query = VrrpQuery::Instances;
        queries
            .send(super::VrrpQueryRequest { query, respond })
            .await
            .unwrap();
        let shown = reply.await.expect("the engine runs");
        let row = shown.lines().nth(1).unwrap_or_default().to_lowercase();
        assert!(row.starts_with("51"), "{shown}");
        assert!(
            row.contains("no-such-if") && row.contains("initialize"),
            "{shown}"
        );
        assert!(
            row.contains("200") && row.contains("192.0.2.254"),
            "{shown}"
        );

        stop.send(true).unwrap();
        engine.await.unwrap().unwrap();
    }

    #[test]
    fn parse_vrrp_query_understands_show_vrrp() {
        assert!(matches!(
            parse_vrrp_query("show vrrp"),
            Some(VrrpQuery::Instances)
        ));
        assert!(matches!(
            parse_vrrp_query("show vrrp instances"),
            Some(VrrpQuery::Instances)
        ));
        assert!(parse_vrrp_query("show bgp").is_none());
        assert!(parse_vrrp_query("show vrrp nonsense").is_none());
        assert!(parse_vrrp_query("show vrrp instances extra").is_none());
    }
}

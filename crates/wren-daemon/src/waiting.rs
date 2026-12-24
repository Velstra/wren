//! Interfaces an engine is configured for but cannot use yet.
//!
//! An interface may appear after the daemon: a VLAN, a tunnel, a USB adapter, or just a
//! slow boot. It may also be deleted and created again under the same name, which leaves
//! the socket that was bound to it deaf. An engine keeps such interfaces in [`Waiting`]
//! and tries them again on its housekeeping tick, while it serves the others.
//!
//! What an engine does on each tick, in this order:
//!
//! 1. Ask [`Receiver::is_lost`] for every open interface. If so, withdraw what depends on
//!    it, drop its state and [`Waiting::add`] it again. An interface created again has
//!    another index and counts as lost, also if both happened between two ticks.
//! 2. [`Waiting::poll`], which hands every interface out exactly once per `add`, after it
//!    exists and the engine's `open` succeeded. `open` also decides whether the addresses
//!    the engine needs are there; an error keeps the interface waiting.
//! 3. Read the addresses of the open interfaces and compare them with those in use
//!    (`connected::IfaceAddrs`, one reading for all). A failure to read them is an error, never an empty list,
//!    so an engine keeps what it has.
//!
//! These are states, not events: a change is seen one tick later at most, and none is
//! reported twice. An address that is back within a tick was never gone. An interface
//! whose link is down is lost as well, and is handed out again once it is up; so that
//! this happens at once, an engine takes the same steps when [`links::Changes`] says so.
//! See [`links`] for what is guaranteed about links.

use std::collections::HashSet;
use std::io;
use std::net::IpAddr;
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

use anyhow::Result;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{info, warn};
use wren_netlink::interface_index;

use crate::bfd::{BfdCommand, BfdConsumer};
use crate::bfd_bgp::Registration;
use crate::bfd_path::Target;
use crate::links;

/// The configured interfaces an engine has no socket on, each with what the engine needs
/// to know about it.
pub(crate) struct Waiting<T> {
    engine: &'static str,
    entries: Vec<Entry<T>>,
}

struct Entry<T> {
    name: String,
    item: T,
    /// Why it could not be used, as last logged.
    reported: Option<String>,
}

impl<T> Waiting<T> {
    /// `engine` names the protocol in the log.
    pub(crate) fn new(engine: &'static str) -> Self {
        Waiting {
            engine,
            entries: Vec::new(),
        }
    }

    pub(crate) fn add(&mut self, name: impl Into<String>, item: T) {
        self.entries.push(Entry {
            name: name.into(),
            item,
            reported: None,
        });
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// What is still waited for.
    #[cfg(any(feature = "vrrp", test))]
    pub(crate) fn items(&self) -> impl Iterator<Item = &T> {
        self.entries.iter().map(|entry| &entry.item)
    }

    /// Try every interface once with `open`. Those it succeeds for are returned and no
    /// longer waited for. Why one failed is logged once, and again when it changes.
    pub(crate) fn poll<O>(
        &mut self,
        open: impl FnMut(&str, &T) -> Result<O>,
    ) -> Vec<(String, T, O)> {
        self.poll_among(
            |name| {
                let exists = interface_index(name)?.is_some();
                if exists {
                    links::usable(name)?;
                }
                Ok(exists)
            },
            open,
        )
    }

    fn poll_among<O>(
        &mut self,
        exists: impl Fn(&str) -> Result<bool>,
        mut open: impl FnMut(&str, &T) -> Result<O>,
    ) -> Vec<(String, T, O)> {
        let mut opened = Vec::new();
        for mut entry in std::mem::take(&mut self.entries) {
            let result = exists(&entry.name).and_then(|exists| {
                anyhow::ensure!(exists, "the interface does not exist");
                open(&entry.name, &entry.item)
            });
            match result {
                Ok(value) => opened.push((entry.name, entry.item, value)),
                Err(error) => {
                    let reason = format!("{error:#}");
                    if entry.reported.as_ref() != Some(&reason) {
                        warn!(interface = %entry.name, %reason,
                            "{} cannot use the interface yet; waiting for it", self.engine);
                        entry.reported = Some(reason);
                    }
                    self.entries.push(entry);
                }
            }
        }
        opened
    }
}

/// The task that receives on an interface's socket. It ends with this handle, so that it
/// does not keep the socket of an interface the engine has let go.
pub(crate) struct Receiver {
    /// `None` for an interface that nothing is received on.
    task: Option<JoinHandle<()>>,
    /// Since when the interface is in use.
    since: Instant,
}

impl Receiver {
    pub(crate) fn new(task: JoinHandle<()>) -> Self {
        Self::with(Some(task))
    }

    /// For an interface that nothing is received on.
    #[cfg(any(feature = "ospf", test))]
    pub(crate) fn none() -> Self {
        Self::with(None)
    }

    fn with(task: Option<JoinHandle<()>>) -> Self {
        Receiver {
            task,
            since: Instant::now(),
        }
    }

    /// Whether the interface `name`, opened as `ifindex`, has to be opened again; logs why.
    pub(crate) fn is_lost(&self, engine: &str, name: &str, ifindex: u32) -> bool {
        let ended = self.task.as_ref().is_some_and(JoinHandle::is_finished);
        let stale = link_stale(ended, ifindex, index_or(name, ifindex));
        let down = links::went_down(name, self.since).then_some("the link went down");
        let Some(why) = stale.or(down) else {
            return false;
        };
        info!(interface = %name, reason = why, "{engine} lets go of the interface");
        true
    }
}

impl Drop for Receiver {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

/// The index `name` has now, 0 if there is no such interface. `known` if that can't be
/// told, for want of descriptors for example: no reason to let go of the interface.
pub(crate) fn index_or(name: &str, known: u32) -> u32 {
    interface_index(name).map_or(known, |index| index.unwrap_or(0))
}

/// Why an open interface must be opened again, if it must: its receiver ended (it gave up
/// on the socket), or the interface is gone or is another one now (deleted, perhaps created
/// again under the same name). `current` is the interface index the name has now, 0 if none.
pub(crate) fn link_stale(receiver_ended: bool, ifindex: u32, current: u32) -> Option<&'static str> {
    if receiver_ended {
        Some("its receiver ended")
    } else if current == 0 {
        Some("the interface is gone")
    } else if current != ifindex {
        Some("the interface was replaced")
    } else {
        None
    }
}

/// Whether the kernel would take `name` as an interface name (`dev_valid_name`).
pub(crate) fn is_interface_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() < libc::IFNAMSIZ
        && name != "."
        && name != ".."
        && !name.contains(|c: char| c == '/' || c == ':' || c == '\0' || c.is_ascii_whitespace())
}

/// Whether `ifname` is administratively up.
pub(crate) fn is_up(ifname: &str) -> bool {
    has_flag(ifname, libc::IFF_UP).unwrap_or(false)
}

/// Whether the interface `ifname` has the flag `flag`, one of `IFF_*`.
pub(crate) fn has_flag(ifname: &str, flag: libc::c_int) -> io::Result<bool> {
    if !is_interface_name(ifname) {
        return Err(io::Error::from_raw_os_error(libc::ENODEV));
    }
    let sock = std::net::UdpSocket::bind((std::net::Ipv4Addr::UNSPECIFIED, 0))?;
    // SAFETY: a zeroed ifreq is valid; the name fits with its NUL (checked above).
    let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
    for (to, from) in req.ifr_name.iter_mut().zip(ifname.bytes()) {
        *to = from as libc::c_char;
    }
    // SAFETY: SIOCGIFFLAGS reads the name from, and writes the flags to, `req`.
    if unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCGIFFLAGS, &mut req) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call succeeded, so the flags are the initialised member of the union.
    Ok(unsafe { req.ifr_ifru.ifru_flags } & flag as libc::c_short != 0)
}

/// The interfaces with an IPv6 link-local address they can send from. One that was just
/// assigned cannot be used until duplicate address detection is over.
pub(crate) fn with_link_local() -> HashSet<String> {
    std::fs::read_to_string("/proc/net/if_inet6")
        .map(|table| parse_link_local(&table))
        .unwrap_or_default()
}

/// [`with_link_local`] over the text of `/proc/net/if_inet6`: per line the address, the
/// interface index, the prefix length, the scope, the flags and the interface name.
fn parse_link_local(table: &str) -> HashSet<String> {
    const SCOPE_LINK: u32 = 0x20;
    const UNUSABLE: u32 = libc::IFA_F_TENTATIVE | libc::IFA_F_DADFAILED;
    let hex = |field: Option<&str>| u32::from_str_radix(field?, 16).ok();
    let usable = table.lines().filter_map(|line| {
        let mut fields = line.split_whitespace().skip(3);
        let link_local = hex(fields.next()) == Some(SCOPE_LINK)
            && hex(fields.next()).is_some_and(|flags| flags & UNUSABLE == 0);
        fields.next().filter(|_| link_local)
    });
    usable.map(str::to_owned).collect()
}

/// Keep the BFD session that BGP wants to the link-local address `peer` on `ifname`, from
/// when the interface can send to it, and move it when the interface was created again.
/// Nothing is `wanted` of a neighbour a reload has removed. Ends with the sender of `wanted`,
/// as wren stops, and leaves the session alone then: its peer has to notice.
pub(crate) async fn follow_bfd_peer(
    peer: IpAddr,
    ifname: String,
    table: u32,
    register: mpsc::Sender<BfdCommand>,
    notify: mpsc::Sender<Target>,
    wanted: watch::Receiver<Option<Registration>>,
) {
    let look = |known| {
        let index = index_or(&ifname, known);
        // Only asked for a new index: the addresses of all interfaces are read for it.
        let can_send = index != 0 && index != known && with_link_local().contains(&ifname);
        (index, can_send)
    };
    follow_bfd_on(look, peer, table, register, notify, wanted).await;
}

/// [`follow_bfd_peer`] on the interface that `look` describes, given the index known so
/// far: its index, 0 if it is gone, and for a new index whether it can send.
async fn follow_bfd_on(
    look: impl Fn(u32) -> (u32, bool),
    peer: IpAddr,
    table: u32,
    register: mpsc::Sender<BfdCommand>,
    notify: mpsc::Sender<Target>,
    mut wanted: watch::Receiver<Option<Registration>>,
) {
    let consumer = BfdConsumer::Bgp;
    let mut registered: Option<(u32, Registration)> = None;
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    loop {
        tokio::select! {
            changed = wanted.changed() => {
                if changed.is_err() {
                    return;
                }
            }
            _ = tick.tick() => {}
        }
        let want = wanted.borrow_and_update().clone();
        if let Some((scope, old)) = registered.take() {
            let gone = look(scope).0 != scope;
            // Another local address is another session.
            if gone
                || !want
                    .as_ref()
                    .is_some_and(|w| w.path.local == old.path.local)
            {
                let command = BfdCommand::Deregister {
                    peer,
                    scope_id: scope,
                    table,
                    local: old.path.local,
                    consumer,
                };
                let _ = register.send(command).await;
            } else {
                registered = Some((scope, old));
            }
            if gone {
                // The BFD session has ended, perhaps too early to find out by itself.
                let _ = notify.send(Target { peer, scope, table }).await;
            }
        }
        let Some(want) = want else { continue };
        let scope_id = match &registered {
            Some((_, old)) if *old == want => continue,
            Some((scope, _)) => *scope,
            None => match look(0) {
                (index, true) => index,
                _ => continue,
            },
        };
        let command = BfdCommand::Register {
            peer,
            scope_id,
            table,
            consumer,
            notify: notify.clone(),
            auth: want.auth.clone(),
            path: want.path,
        };
        let _ = register.send(command).await;
        registered = Some((scope_id, want));
    }
}

fn of<'a>(
    section: &'static str,
    names: impl Iterator<Item = &'a String>,
) -> impl Iterator<Item = (&'static str, &'a str)> {
    names.map(move |name| (section, name.as_str()))
}

/// The sections whose protocol stops if one of its interfaces does not exist at startup.
const NEEDED_AT_START: [&str; 1] = ["babel"];

/// What `wren check` says about the interfaces of enabled protocols that do not exist
/// here, one line per protocol and interface. The file is valid all the same.
pub(crate) fn missing(cfg: &wren_config::Config, exists: impl Fn(&str) -> bool) -> Vec<String> {
    let mut used: Vec<(&str, &str)> = Vec::new();
    if let Some(c) = cfg.rip.as_ref().filter(|c| c.enabled) {
        used.extend(of("rip", c.interfaces.iter()));
    }
    if let Some(c) = cfg.ripng.as_ref().filter(|c| c.enabled) {
        used.extend(of("ripng", c.interfaces.iter()));
    }
    if let Some(c) = cfg.ospf.as_ref().filter(|c| c.enabled) {
        let own_area = c.interface.iter().map(|i| &i.name);
        used.extend(of("ospf", c.interfaces.iter().chain(own_area)));
    }
    if let Some(c) = cfg.ospf3.as_ref().filter(|c| c.enabled) {
        let own_area = c.interface.iter().map(|i| &i.name);
        used.extend(of("ospf3", c.interfaces.iter().chain(own_area)));
    }
    if let Some(c) = cfg.babel.as_ref().filter(|c| c.enabled) {
        used.extend(of("babel", c.interfaces.iter()));
    }
    if let Some(c) = cfg.isis.as_ref().filter(|c| c.enabled) {
        used.extend(of("isis", c.interfaces.iter()));
    }
    if let Some(c) = cfg.multicast.as_ref().filter(|c| c.enabled) {
        used.extend(of("multicast", c.interfaces.iter().map(|i| &i.name)));
        if let Some(pim) = c.pim.as_ref().filter(|p| p.enabled) {
            used.extend(of("multicast.pim", pim.interfaces.iter()));
        }
    }
    if let Some(c) = cfg.bgp.as_ref().filter(|c| c.enabled) {
        let scopes = c.neighbor.iter().filter_map(|n| n.address.split_once('%'));
        used.extend(scopes.map(|(_, ifname)| ("bgp", ifname)));
    }
    let spb = cfg.spb_settings().ok().flatten();
    let ports = spb.iter().flat_map(|s| &s.interfaces);
    used.extend(ports.map(|p| ("spb", p.name.as_str())));

    let mut lines: Vec<String> = Vec::new();
    let mut push = |line: String| {
        if !lines.contains(&line) {
            lines.push(line);
        }
    };
    for (section, name) in used.into_iter().filter(|(_, name)| !exists(name)) {
        let effect = if NEEDED_AT_START.contains(&section) {
            "the protocol does not run without it"
        } else {
            "the protocol starts on it once it appears"
        };
        push(format!(
            "[{section}] interface {name:?} does not exist; {effect}"
        ));
    }
    for name in cfg.vrrp.iter().map(|v| v.interface.as_str()) {
        if !exists(name) {
            push(format!(
                "[[vrrp]] interface {name:?} does not exist; the virtual router starts on it once it appears"
            ));
        }
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bfd_path::PathOptions;

    fn names<T, O>(opened: &[(String, T, O)]) -> Vec<&str> {
        opened.iter().map(|(name, _, _)| name.as_str()).collect()
    }

    #[tokio::test(start_paused = true)]
    async fn a_bfd_peer_follows_its_interface_and_the_configuration() {
        let peer: IpAddr = "fe80::2".parse().unwrap();
        let (register, mut commands) = mpsc::channel(8);
        let (notify, mut downs) = mpsc::channel(8);
        let with_key = |secret: &str| Registration {
            auth: Some(wren_bfd::AuthConfig {
                auth_type: wren_bfd::AuthType::KeyedSha1,
                key_id: 1,
                secret: secret.into(),
            }),
            path: PathOptions::SINGLE_HOP,
        };
        let (want, wanted) = watch::channel(Some(with_key("a")));
        let (interface, state) = watch::channel((0, false));
        let look = move |_| *state.borrow();
        let follower = tokio::spawn(follow_bfd_on(look, peer, 254, register, notify, wanted));
        let mut said = async || {
            tokio::time::sleep(Duration::from_secs(3)).await;
            let mut said = Vec::new();
            while let Ok(command) = commands.try_recv() {
                said.push(match command {
                    BfdCommand::Register { scope_id, .. } => format!("register on {scope_id}"),
                    BfdCommand::Deregister { scope_id, .. } => format!("deregister on {scope_id}"),
                    BfdCommand::LocalAddress { .. } => unreachable!(),
                });
            }
            while let Ok(down) = downs.try_recv() {
                said.push(format!("down on {}", down.scope));
            }
            said
        };
        interface.send_replace((7, false));
        assert!(said().await.is_empty(), "no address yet");
        interface.send_replace((7, true));
        assert_eq!(said().await, ["register on 7"]);
        // Created again, and not ready yet: the old session ends now, not with the new one.
        interface.send_replace((9, false));
        assert_eq!(said().await, ["deregister on 7", "down on 7"]);
        interface.send_replace((9, true));
        assert_eq!(said().await, ["register on 9"]);

        // Reloads: another key, the neighbour removed, and added again.
        want.send_replace(Some(with_key("b")));
        assert_eq!(said().await, ["register on 9"]);
        want.send_replace(Some(with_key("b")));
        assert!(said().await.is_empty(), "nothing has changed");
        want.send_replace(None);
        assert_eq!(
            said().await,
            ["deregister on 9"],
            "BGP has let go of it itself"
        );
        interface.send_replace((11, true));
        assert!(said().await.is_empty(), "not wanted");
        want.send_replace(Some(with_key("b")));
        assert_eq!(said().await, ["register on 11"]);
        interface.send_replace((0, false));
        assert_eq!(said().await, ["deregister on 11", "down on 11"]);

        // When wren stops nothing is said, or the peer would be told as well.
        interface.send_replace((12, true));
        assert_eq!(said().await, ["register on 12"]);
        drop(want);
        assert!(said().await.is_empty());
        assert!(follower.is_finished());
    }

    #[test]
    fn an_interface_is_opened_once_it_exists_and_can_be() {
        let mut waiting = Waiting::new("TEST");
        waiting.add("lan0", 1);
        waiting.add("wan0", 2);

        let opened = waiting.poll_among(|name| Ok(name == "lan0"), |_, item| Ok(*item));
        assert_eq!(names(&opened), ["lan0"]);
        assert_eq!(opened[0].2, 1);

        let opened = waiting.poll_among(|_| Ok(true), |_, _| -> Result<()> { anyhow::bail!("no") });
        assert!(opened.is_empty());

        let opened = waiting.poll_among(|_| Ok(true), |_, item| Ok(*item));
        assert_eq!(names(&opened), ["wan0"]);
        assert!(waiting.is_empty());
    }

    #[test]
    fn a_missing_interface_is_not_opened() {
        let mut waiting = Waiting::new("TEST");
        waiting.add("lan0", ());
        let opened = waiting.poll_among(|_| Ok(false), |_, _| -> Result<()> { panic!("opened") });
        assert!(opened.is_empty());
        assert!(!waiting.is_empty());
    }

    #[test]
    fn each_reason_is_kept_so_that_it_is_logged_once() {
        let mut waiting = Waiting::new("TEST");
        waiting.add("lan0", ());
        let reason = |w: &Waiting<()>| w.entries[0].reported.clone();
        waiting.poll_among(|_| Ok(false), |_, _| Ok(()));
        assert_eq!(
            reason(&waiting).as_deref(),
            Some("the interface does not exist")
        );
        waiting.poll_among(
            |_| Ok(true),
            |_, _| -> Result<()> { anyhow::bail!("no address") },
        );
        assert_eq!(reason(&waiting).as_deref(), Some("no address"));
    }

    #[test]
    fn a_link_is_stale_once_deleted_replaced_or_deaf() {
        assert_eq!(link_stale(false, 7, 7), None);
        assert!(link_stale(true, 7, 7).is_some());
        assert!(link_stale(false, 7, 0).is_some(), "deleted");
        assert!(link_stale(false, 7, 9).is_some(), "created again");
    }

    #[test]
    fn interface_names_are_what_the_kernel_takes() {
        for name in ["eth0", "br-lan.100", "a", "fifteen-letters"] {
            assert!(is_interface_name(name), "{name}");
        }
        for name in [
            "",
            ".",
            "..",
            "a/b",
            "a:1",
            "a b",
            "a\0",
            "sixteen-letters!",
        ] {
            assert!(!is_interface_name(name), "{name:?}");
        }
    }

    #[test]
    fn a_missing_interface_is_not_up() {
        assert!(!is_up("no-such-if"));
        assert!(!is_up("a-name-that-is-too-long"));
    }

    #[test]
    fn a_link_local_address_counts_once_it_can_be_used() {
        let line = |scope: &str, flags: &str, name: &str| {
            format!("fe800000000000000000000000000001 02 40 {scope} {flags}     {name}\n")
        };
        let usable = |table: String| parse_link_local(&table).contains("eth0");
        assert!(usable(line("20", "80", "eth0")));
        assert!(usable(line("20", "40", "eth1") + &line("20", "80", "eth0")));
        assert!(!usable(line("20", "c0", "eth0")), "tentative");
        assert!(!usable(line("20", "88", "eth0")), "duplicate");
        assert!(!usable(line("00", "80", "eth0")), "global");
        assert!(!usable(line("20", "80", "eth1")), "another interface");
        assert!(!usable(String::new()));
    }

    #[test]
    fn missing_interfaces_are_listed_once_per_protocol_that_runs() {
        let cfg = wren_config::Config::from_toml(
            r#"
            router-id = "10.0.0.1"
            [rip]
            enabled = true
            interfaces = ["lan0", "wan0"]
            [ripng]
            enabled = false
            interfaces = ["wan0"]
            [ospf]
            enabled = true
            interfaces = ["wan0"]
            [[ospf.interface]]
            name = "tun0"
            area = "0.0.0.1"
            [bgp]
            enabled = true
            local-as = 65001
            [[bgp.neighbor]]
            address = "fe80::1%wan0"
            remote-as = 65002
            [[bgp.neighbor]]
            address = "fe80::2%wan0"
            remote-as = 65002
            [[bgp.neighbor]]
            address = "10.0.0.2"
            remote-as = 65002
            [[vrrp]]
            interface = "wan0"
            vrid = 51
            virtual-address = ["192.0.2.254"]
            "#,
        )
        .unwrap();
        let starts = |section: &str, name: &str| {
            format!(
                "[{section}] interface \"{name}\" does not exist; \
                 the protocol starts on it once it appears"
            )
        };
        assert_eq!(
            missing(&cfg, |name| name == "lan0"),
            [
                starts("rip", "wan0"),
                starts("ospf", "wan0"),
                starts("ospf", "tun0"),
                starts("bgp", "wan0"),
                "[[vrrp]] interface \"wan0\" does not exist; \
                 the virtual router starts on it once it appears"
                    .into(),
            ]
        );
        assert!(missing(&cfg, |_| true).is_empty());
    }
}

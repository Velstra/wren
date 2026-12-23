//! The BFD sessions of the BGP neighbours: what the configuration asks for, and what a
//! reload has to change about it.

use std::collections::HashMap;
use std::net::IpAddr;

use anyhow::{bail, Context, Result};
use tokio::sync::{mpsc, watch};
use tracing::warn;
use wren_bfd::AuthConfig;
use wren_config::{Bgp, BgpNeighbor, Config};
use wren_core::RT_TABLE_MAIN;

use crate::bfd::{BfdCommand, BfdConsumer};
use crate::bfd_path::{is_link_local, Hops, PathOptions, Reach, Target};
use crate::waiting::follow_bfd_peer;

/// The session one neighbour asks for.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Registration {
    /// A key of its own, or `None` for the one of `[bfd]`.
    pub(crate) auth: Option<AuthConfig>,
    pub(crate) path: PathOptions,
}

/// The sessions of all neighbours with `bfd = true`, by address and name of the interface.
#[derive(Clone, Default, PartialEq, Eq, Debug)]
struct Registrations {
    /// The routing table of BGP's VRF.
    table: u32,
    peers: HashMap<(IpAddr, Option<String>), Registration>,
}

/// Work out the kind of session `n`, at `addr`, gets and its limits, or say what is wrong
/// with its `bfd-…` settings.
pub fn path_options(bgp: &Bgp, n: &BgpNeighbor, addr: IpAddr) -> Result<PathOptions> {
    let external = n.local_as.unwrap_or(bgp.local_as) != n.remote_as;
    let hops = n.ebgp_multihop.or(n.ttl_security).unwrap_or(1);
    let link_local = is_link_local(addr);
    let reach = match n.bfd_multihop {
        Some(true) if link_local => {
            bail!("bgp neighbor {addr} bfd-multihop needs an address that is not link-local")
        }
        Some(true) => Reach::Fixed(Hops::Multi),
        Some(false) => Reach::Fixed(Hops::Single),
        None if !link_local && (!external || hops > 1) => Reach::Auto,
        None => Reach::Fixed(Hops::Single),
    };
    let min_ttl = match (n.bfd_min_ttl, n.ttl_security) {
        (Some(0), _) => bail!("bgp neighbor {addr} bfd-min-ttl must be 1..=255"),
        (Some(_), _) if n.bfd_multihop == Some(false) => {
            bail!("bgp neighbor {addr} bfd-min-ttl is for multihop BFD, which bfd-multihop = false turns off; single-hop always requires 255")
        }
        (Some(ttl), _) => ttl,
        // The same number of hops as for the BGP session itself.
        (None, Some(hops)) => u8::MAX - (hops.max(1) - 1),
        (None, None) => 1,
    };
    let local = match n.update_source.as_deref() {
        Some(s) => Some(s.parse().with_context(|| {
            format!("bgp neighbor {addr} update-source {s:?} must be an IP address")
        })?),
        None => None,
    };
    Ok(PathOptions {
        reach,
        local,
        min_ttl,
        limited: n.bfd_min_ttl.is_some(),
    })
}

/// `new`, as far as BGP will act on it: a reload adds and removes neighbours, but leaves
/// those that stay, and BGP itself, as they are. BFD has to follow the session BGP runs, not
/// the one it would run after a restart, so only the `bfd…` keys of such a neighbour count.
fn as_running(running: &Bgp, new: &Bgp) -> Bgp {
    let merge = |n: &BgpNeighbor| match running.neighbor.iter().find(|r| r.address == n.address) {
        None => n.clone(),
        Some(r) => BgpNeighbor {
            remote_as: r.remote_as,
            local_as: r.local_as,
            update_source: r.update_source.clone(),
            ebgp_multihop: r.ebgp_multihop,
            ttl_security: r.ttl_security,
            ..n.clone()
        },
    };
    Bgp {
        neighbor: new.neighbor.iter().map(merge).collect(),
        ..running.clone()
    }
}

/// Keeps the BFD engine in step with the neighbours of the running BGP engine.
pub struct BgpSessions {
    running: Bgp,
    registered: Registrations,
    /// What each neighbour on a named interface is to have. The interface can come later than
    /// wren and go again, so a task of its own registers it, see [`follow_bfd_peer`].
    followed: HashMap<(IpAddr, String), watch::Sender<Option<Registration>>>,
    register: mpsc::Sender<BfdCommand>,
    notify: mpsc::Sender<Target>,
}

impl BgpSessions {
    /// Register the neighbours of `bgp`, which the BGP engine was started with. When BFD
    /// reports one of them down, it does so through `notify`.
    pub async fn start(
        cfg: &Config,
        bgp: &Bgp,
        register: mpsc::Sender<BfdCommand>,
        notify: mpsc::Sender<Target>,
    ) -> BgpSessions {
        let mut sessions = BgpSessions {
            running: bgp.clone(),
            registered: Registrations::default(),
            followed: HashMap::new(),
            register,
            notify,
        };
        sessions.change_to(registrations(cfg, bgp)).await;
        sessions
    }

    /// Follow a reload to `cfg`. `start_engine` starts the BFD engine if it is not running.
    pub async fn reload(&mut self, cfg: &Config, start_engine: impl FnOnce()) {
        let Some(new) = cfg.bgp.as_ref().filter(|b| b.enabled) else {
            return;
        };
        self.running = as_running(&self.running, new);
        let mut wanted = registrations(cfg, &self.running);
        wanted.table = self.registered.table;
        if !wanted.peers.is_empty() {
            start_engine();
        }
        self.change_to(wanted).await;
    }

    async fn change_to(&mut self, wanted: Registrations) {
        for command in self.registered.changes_to(&wanted, &self.notify) {
            let _ = self.register.send(command).await;
        }
        self.registered = wanted;
        self.follow();
    }

    /// Tell the tasks of the neighbours on a named interface what is wanted of them now.
    fn follow(&mut self) {
        let Registrations { table, peers } = &self.registered;
        for ((peer, ifname), wanted) in &self.followed {
            let registration = peers.get(&(*peer, Some(ifname.clone())));
            wanted.send_replace(registration.cloned());
        }
        for ((peer, ifname), registration) in peers {
            let Some(ifname) = ifname else { continue };
            let start = || {
                let (sender, wanted) = watch::channel(Some(registration.clone()));
                let (register, notify) = (self.register.clone(), self.notify.clone());
                let ifname = ifname.clone();
                tokio::spawn(follow_bfd_peer(
                    *peer, ifname, *table, register, notify, wanted,
                ));
                sender
            };
            self.followed
                .entry((*peer, ifname.clone()))
                .or_insert_with(start);
        }
    }
}

/// The sessions the configuration asks for. A neighbour whose settings are of no use is
/// left out with a warning.
fn registrations(cfg: &Config, bgp: &Bgp) -> Registrations {
    let vrf = bgp.vrf.as_deref();
    let mut out = Registrations {
        table: vrf
            .and_then(|name| cfg.vrf_table(name))
            .unwrap_or(RT_TABLE_MAIN),
        peers: HashMap::new(),
    };
    for n in bgp.neighbor.iter().filter(|n| n.bfd) {
        let (addr, ifname) = match crate::parse_neighbor_addr(&n.address) {
            Ok(peer) => peer,
            Err(e) => {
                warn!(error = %e, "skipping BFD for an unparsable neighbour address");
                continue;
            }
        };
        let path = match path_options(bgp, n, addr) {
            Ok(path) => path,
            Err(e) => {
                warn!(error = %e, "skipping BFD for this neighbour");
                continue;
            }
        };
        // A per-neighbour key overrides the global `[bfd]` one, so distinct peers can
        // authenticate with distinct passwords; `None` inherits the global key (applied in
        // the BFD engine).
        let auth = crate::neighbor_bfd_auth(n).expect("an admitted BFD key");
        out.peers
            .insert((addr, ifname), Registration { auth, path });
    }
    out
}

impl Registrations {
    /// What to tell the BFD engine to get from these sessions to those of `new`: nothing
    /// about a neighbour whose settings are the same, so its session is not touched. Those on
    /// a named interface are not among them.
    fn changes_to(&self, new: &Registrations, notify: &mpsc::Sender<Target>) -> Vec<BfdCommand> {
        let same_session = |peer, r: &Registration| {
            let other = new.peers.get(peer);
            other.is_some_and(|o| o.path.local == r.path.local)
        };
        let ended = self.anywhere().filter(|(peer, r)| !same_session(peer, r));
        let deregister = ended.map(|(&(peer, _), r)| BfdCommand::Deregister {
            peer,
            scope_id: 0,
            table: self.table,
            local: r.path.local,
            consumer: BfdConsumer::Bgp,
        });
        let changed = new
            .anywhere()
            .filter(|(peer, r)| self.peers.get(peer) != Some(r));
        let register = changed.map(|(&(peer, _), r)| BfdCommand::Register {
            peer,
            scope_id: 0,
            table: new.table,
            consumer: BfdConsumer::Bgp,
            notify: notify.clone(),
            auth: r.auth.clone(),
            path: r.path,
        });
        deregister.chain(register).collect()
    }

    /// The neighbours that are not tied to an interface by name.
    fn anywhere(&self) -> impl Iterator<Item = (&(IpAddr, Option<String>), &Registration)> {
        self.peers
            .iter()
            .filter(|((_, ifname), _)| ifname.is_none())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bgp(neighbors: &str) -> Config {
        let toml = format!("[bgp]\nenabled = true\nlocal-as = 65001\n{neighbors}");
        Config::from_toml(&toml).unwrap()
    }

    fn neighbor(address: &str, remote_as: u32, more: &str) -> String {
        format!(
            "[[bgp.neighbor]]\naddress = \"{address}\"\nremote-as = {remote_as}\nbfd = true\n{more}\n"
        )
    }

    fn options(address: &str, remote_as: u32, more: &str) -> Result<PathOptions> {
        let cfg = bgp(&neighbor(address, remote_as, more));
        let bgp = cfg.bgp.unwrap();
        path_options(&bgp, &bgp.neighbor[0], address.parse().unwrap())
    }

    #[test]
    fn the_kind_follows_from_what_bgp_allows() {
        let (single, multi) = (Reach::Fixed(Hops::Single), Reach::Fixed(Hops::Multi));
        let cases = [
            (65001, "", Reach::Auto),
            (65002, "", single),
            (65002, "ebgp-multihop = 1", single),
            (65002, "ebgp-multihop = 2", Reach::Auto),
            (65002, "ttl-security = 1", single),
            (65002, "ttl-security = 3", Reach::Auto),
            // With this session's own AS it is an internal one, and the other way round.
            (65002, "local-as = 65002", Reach::Auto),
            (65001, "local-as = 65003", single),
            (65002, "bfd-multihop = true", multi),
            (65001, "bfd-multihop = false", single),
        ];
        for (remote_as, more, reach) in cases {
            for address in ["192.0.2.2", "2001:db8::2"] {
                let got = options(address, remote_as, more).unwrap();
                assert_eq!(got.reach, reach, "{address} AS {remote_as} {more}");
            }
        }
        // No router forwards a link-local address.
        assert_eq!(options("fe80::2", 65001, "").unwrap().reach, single);
    }

    #[test]
    fn the_minimum_ttl_is_that_of_ttl_security_unless_configured() {
        let min = |more| options("192.0.2.2", 65002, more).unwrap().min_ttl;
        assert_eq!(min(""), 1);
        assert_eq!(min("ebgp-multihop = 3"), 1);
        assert_eq!(min("ttl-security = 1"), 255);
        assert_eq!(min("ttl-security = 3"), 253);
        assert_eq!(min("ttl-security = 255"), 1);
        assert_eq!(min("ttl-security = 3\nbfd-min-ttl = 250"), 250);
    }

    #[test]
    fn settings_that_contradict_each_other_are_refused() {
        for (address, more, why) in [
            ("192.0.2.2", "bfd-min-ttl = 0", "1..=255"),
            (
                "192.0.2.2",
                "bfd-multihop = false\nbfd-min-ttl = 254",
                "bfd-multihop = false",
            ),
            ("fe80::2", "bfd-multihop = true", "link-local"),
        ] {
            let e = options(address, 65002, more).unwrap_err().to_string();
            assert!(e.contains(why), "{more}: {e}");
        }
    }

    /// The commands from one set of neighbours to another, in short.
    fn changes(old: &str, new: &str) -> Vec<String> {
        let of = |neighbors| {
            let cfg = bgp(neighbors);
            registrations(&cfg, cfg.bgp.as_ref().unwrap())
        };
        let (notify, _down) = mpsc::channel(1);
        let commands = of(old).changes_to(&of(new), &notify);
        let short = commands.iter().map(|c| match c {
            BfdCommand::Register { peer, path, .. } => format!("+{peer} {}", path.min_ttl),
            BfdCommand::Deregister { peer, .. } => format!("-{peer}"),
            BfdCommand::LocalAddress { .. } => unreachable!(),
        });
        short.collect()
    }

    #[test]
    fn a_reload_names_only_the_neighbours_that_changed() {
        let a = neighbor("192.0.2.2", 65001, "");
        let b = neighbor("192.0.2.3", 65001, "bfd-min-ttl = 250");
        let both = format!("{a}{b}");
        assert_eq!(changes(&both, &both), [""; 0]);
        // Something about the neighbour that is no business of BFD's.
        let other = neighbor("192.0.2.2", 65001, "description = \"x\"");
        assert_eq!(changes(&a, &other), [""; 0]);
        assert_eq!(changes(&a, &both), ["+192.0.2.3 250"]);
        assert_eq!(changes(&both, &a), ["-192.0.2.3"]);
        // A limit is changed in place, another local address is another session.
        let limit = neighbor("192.0.2.3", 65001, "bfd-min-ttl = 251");
        assert_eq!(changes(&b, &limit), ["+192.0.2.3 251"]);
        let local = "bfd-min-ttl = 250\nupdate-source = \"192.0.2.1\"";
        let local = neighbor("192.0.2.3", 65001, local);
        assert_eq!(changes(&b, &local), ["-192.0.2.3", "+192.0.2.3 250"]);
    }

    #[tokio::test]
    async fn a_reload_follows_the_neighbour_as_bgp_runs_it() {
        let a = neighbor("192.0.2.2", 65001, "update-source = \"192.0.2.1\"");
        let cfg = bgp(&a);
        let (register, mut commands) = mpsc::channel(8);
        let (notify, _down) = mpsc::channel(1);
        let mut sessions =
            BgpSessions::start(&cfg, cfg.bgp.as_ref().unwrap(), register, notify).await;
        assert!(matches!(
            commands.try_recv(),
            Ok(BfdCommand::Register { .. })
        ));

        // BGP goes on with the old source until it is restarted, and so does BFD.
        let changed = neighbor("192.0.2.2", 65001, "update-source = \"192.0.2.9\"");
        sessions.reload(&bgp(&changed), || ()).await;
        assert!(commands.try_recv().is_err());

        // A limit of BFD's own takes effect.
        let limited = format!("{changed}bfd-min-ttl = 250\n");
        sessions.reload(&bgp(&limited), || ()).await;
        let Ok(BfdCommand::Register { path, .. }) = commands.try_recv() else {
            panic!("a new limit is registered");
        };
        assert_eq!(path.min_ttl, 250);
        assert_eq!(path.local, Some("192.0.2.1".parse().unwrap()));

        // Removed and added again, the neighbour is a new one to BGP too.
        sessions.reload(&bgp(""), || ()).await;
        let removed = commands.try_recv();
        assert!(matches!(removed, Ok(BfdCommand::Deregister { .. })));
        let mut started = false;
        sessions.reload(&bgp(&changed), || started = true).await;
        let Ok(BfdCommand::Register { path, .. }) = commands.try_recv() else {
            panic!("the neighbour is registered again");
        };
        assert_eq!(path.local, Some("192.0.2.9".parse().unwrap()));
        assert!(started);
    }

    /// A neighbour on a named interface keeps its task over reloads, also while it is removed,
    /// so that what the task registers and ends stays in order.
    #[tokio::test]
    async fn a_neighbour_on_a_named_interface_is_left_to_its_task() {
        let scoped = neighbor("fe80::2%absent0", 65002, "");
        let cfg = bgp(&scoped);
        let (register, mut commands) = mpsc::channel(8);
        let (notify, _down) = mpsc::channel(1);
        let mut sessions =
            BgpSessions::start(&cfg, cfg.bgp.as_ref().unwrap(), register, notify).await;
        let key = ("fe80::2".parse().unwrap(), "absent0".to_string());
        let wanted = |s: &BgpSessions| s.followed[&key].borrow().clone();
        assert!(wanted(&sessions).is_some());
        sessions.reload(&bgp(""), || ()).await;
        assert!(wanted(&sessions).is_none());
        let limited = format!("{scoped}bfd-auth-type = \"simple\"\nbfd-auth-key = \"k\"\n");
        sessions.reload(&bgp(&limited), || ()).await;
        assert!(wanted(&sessions).unwrap().auth.is_some());
        assert_eq!(sessions.followed.len(), 1);
        assert!(commands.try_recv().is_err(), "the interface does not exist");
    }
}

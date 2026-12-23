//! What a configuration reload changes in BGP: neighbours come and go, and every other
//! change waits for a restart of wren. That is said in the log, so that nobody relies on
//! a filter that is not in force.

use std::collections::HashMap;
use std::net::IpAddr;

use wren_config::{BgpNeighbor, Config};
use wren_filter::Filter;

use crate::bgp::{BgpPeerCfg, BgpReconfig};
use crate::bgp_vpn::VpnConfig;

/// The BGP configuration the running engine works with.
pub struct Running {
    /// `None` if BGP was not enabled at start.
    global: Option<Global>,
    /// The neighbours as they were when their sessions were set up.
    peers: HashMap<IpAddr, Neighbor>,
}

/// The settings that are not those of one neighbour.
#[derive(PartialEq)]
struct Global {
    /// `[bgp]` without its neighbours, with the router ID in force.
    bgp: wren_config::Bgp,
    /// The table of the VRF that BGP runs in.
    table: Option<u32>,
    /// What VPNv4 imports into and exports from the VRFs.
    vpn: VpnConfig,
    /// The protocols whose routes each VRF exports.
    vpn_sources: Vec<Vec<String>>,
    /// The filter `[export] bgp` names.
    export: Option<Filter>,
}

/// A neighbour as it is configured, for the options that others than the engine use,
/// such as `bfd`, and as the engine has it, with its filters.
#[derive(Clone, PartialEq)]
struct Neighbor {
    configured: BgpNeighbor,
    resolved: BgpPeerCfg,
}

/// What a reload asks of the running engine.
pub struct Changes {
    /// The neighbours to add and to remove.
    pub neighbors: BgpReconfig,
    /// What has changed and stays as it was until wren is restarted.
    pub needs_restart: Vec<String>,
    added: Vec<Neighbor>,
}

/// `None` if BGP is not enabled.
fn global(cfg: &Config) -> Option<Global> {
    let bgp = cfg.bgp.as_ref().filter(|b| b.enabled)?;
    let export = cfg.export.as_ref().and_then(|e| e.bgp.as_ref());
    let sources = cfg.vrfs.iter().map(|v| v.vpn_export.clone());
    Some(Global {
        bgp: wren_config::Bgp {
            neighbor: Vec::new(),
            router_id: bgp.router_id.clone().or_else(|| cfg.router_id.clone()),
            ..bgp.clone()
        },
        table: bgp.vrf.as_ref().and_then(|name| cfg.vrf_table(name)),
        vpn_sources: sources.filter(|s| !s.is_empty()).collect(),
        // A configuration with an error in these is not used and does not get here.
        vpn: crate::build_vpn(cfg).unwrap_or_default(),
        export: export.and_then(|name| crate::compile_named_filters(cfg).ok()?.remove(name)),
    })
}

/// The configured neighbours, each with what [`crate::build_bgp_config`] made of it.
fn neighbors(cfg: &Config, resolved: &[BgpPeerCfg]) -> Vec<Neighbor> {
    let configured = cfg.bgp.iter().flat_map(|b| &b.neighbor);
    let pairs = configured.zip(resolved);
    pairs
        .map(|(configured, resolved)| Neighbor {
            configured: configured.clone(),
            resolved: resolved.clone(),
        })
        .collect()
}

/// `neighbor` without BFD, which is set up when wren starts.
fn without_bfd(neighbor: Neighbor) -> Neighbor {
    Neighbor {
        configured: BgpNeighbor {
            bfd: false,
            ..neighbor.configured
        },
        ..neighbor
    }
}

impl Running {
    /// The engine was started with `cfg` and its resolved neighbours.
    pub fn new(cfg: &Config, peers: &[BgpPeerCfg]) -> Self {
        let peers = neighbors(cfg, peers).into_iter();
        Self {
            global: global(cfg),
            peers: peers.map(|n| (n.resolved.addr, n)).collect(),
        }
    }

    /// Compare with a configuration that was read anew.
    pub fn changes(&self, cfg: &Config, peers: &[BgpPeerCfg]) -> Changes {
        let new_global = global(cfg);
        let mut changes = Changes {
            neighbors: BgpReconfig {
                add: Vec::new(),
                remove: Vec::new(),
            },
            needs_restart: Vec::new(),
            added: Vec::new(),
        };
        let needs_restart = &mut changes.needs_restart;
        // Without an engine there is nobody to take a neighbour, and an engine is not
        // stopped by a reload.
        match (&self.global, &new_global) {
            (None, None) => return changes,
            (None, Some(_)) => {
                needs_restart.push("BGP is enabled".into());
                return changes;
            }
            (Some(_), None) => {
                needs_restart.push("BGP is disabled".into());
                return changes;
            }
            (Some(old), Some(new)) => {
                let vrfs = |g: &Global| (g.table, g.vpn.clone(), g.vpn_sources.clone());
                let parts = [
                    (old.bgp != new.bgp, "[bgp] or the router-id"),
                    (vrfs(old) != vrfs(new), "[[vrf]]"),
                    (old.export != new.export, "the filter of [export] bgp"),
                ];
                let changed = parts.iter().filter(|(changed, _)| *changed);
                needs_restart.extend(changed.map(|(_, what)| what.to_string()));
            }
        }
        for neighbor in neighbors(cfg, peers) {
            let addr = neighbor.resolved.addr;
            match self.peers.get(&addr) {
                None => {
                    if neighbor.configured.bfd {
                        needs_restart.push(format!("BFD for the new neighbor {addr}"));
                    }
                    changes.neighbors.add.push(neighbor.resolved.clone());
                    changes.added.push(without_bfd(neighbor));
                }
                Some(old) if *old != neighbor => {
                    needs_restart.push(format!("neighbor {addr}"));
                }
                Some(_) => {}
            }
        }
        for (addr, old) in &self.peers {
            if !peers.iter().any(|p| p.addr == *addr) {
                if old.configured.bfd {
                    needs_restart.push(format!("BFD for the removed neighbor {addr}"));
                }
                changes.neighbors.remove.push(*addr);
            }
        }
        changes
    }

    /// The engine has taken over the neighbours of `changes`.
    pub fn follow(&mut self, changes: Changes) {
        let gone = &changes.neighbors.remove;
        self.peers.retain(|addr, _| !gone.contains(addr));
        let added = changes.added.into_iter();
        self.peers.extend(added.map(|n| (n.resolved.addr, n)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEAD: &str = "router-id = \"10.0.0.1\"\n[bgp]\nenabled = true\nlocal-as = 65001\n";
    const PEER: &str = "[[bgp.neighbor]]\naddress = \"10.0.0.2\"\nremote-as = 65002\n";
    const OTHER: &str = "[[bgp.neighbor]]\naddress = \"10.0.0.3\"\nremote-as = 65003\n";

    fn filter(action: &str) -> String {
        format!("[[filter]]\nname = \"out\"\ndefault = \"{action}\"\n")
    }

    fn read(text: &str) -> (Config, Vec<BgpPeerCfg>) {
        let cfg = Config::from_toml(text).unwrap();
        let by_name = crate::compile_named_filters(&cfg).unwrap();
        let peers = match &cfg.bgp {
            Some(bgp) => crate::build_bgp_config(&cfg, bgp, &by_name).unwrap().peers,
            None => Vec::new(),
        };
        (cfg, peers)
    }

    fn running(text: &str) -> Running {
        let (cfg, peers) = read(text);
        Running::new(&cfg, &peers)
    }

    fn follow(running: &mut Running, text: &str) {
        let (cfg, peers) = read(text);
        running.follow(running.changes(&cfg, &peers));
    }

    /// The neighbours added and removed, and what waits for a restart.
    fn reload(running: &Running, text: &str) -> (Vec<String>, Vec<String>, Vec<String>) {
        let (cfg, peers) = read(text);
        let changes = running.changes(&cfg, &peers);
        let add = changes.neighbors.add.iter().map(|p| p.addr.to_string());
        let remove = changes.neighbors.remove.iter().map(|a| a.to_string());
        (add.collect(), remove.collect(), changes.needs_restart)
    }

    fn strings(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn neighbours_come_and_go_without_a_restart() {
        let mut running = running(&format!("{HEAD}{PEER}"));
        let both = format!("{HEAD}{PEER}{OTHER}");
        assert_eq!(
            reload(&running, &both),
            (strings(&["10.0.0.3"]), vec![], vec![])
        );
        follow(&mut running, &both);
        assert_eq!(reload(&running, &both), (vec![], vec![], vec![]));
        let other = format!("{HEAD}{OTHER}");
        let removed = (vec![], strings(&["10.0.0.2"]), vec![]);
        assert_eq!(reload(&running, &other), removed);
        follow(&mut running, &other);
        assert_eq!(reload(&running, &other), (vec![], vec![], vec![]));
    }

    #[test]
    fn a_changed_neighbour_waits_for_a_restart() {
        let export = format!("{HEAD}{PEER}export = \"out\"\n");
        let running = running(&format!("{export}{}", filter("accept")));
        let waits = (vec![], vec![], strings(&["neighbor 10.0.0.2"]));
        // The filter is another one, the same name has other rules, a timer.
        let without = format!("{HEAD}{PEER}{}", filter("accept"));
        assert_eq!(reload(&running, &without), waits);
        let rewritten = format!("{export}{}", filter("reject"));
        assert_eq!(reload(&running, &rewritten), waits);
        // Still so at the next reload, and no longer once the change is undone.
        assert_eq!(reload(&running, &rewritten), waits);
        let timer = format!("{export}hold-time = 30\n{}", filter("accept"));
        assert_eq!(reload(&running, &timer), waits);
        let same = format!("{export}{}", filter("accept"));
        assert_eq!(reload(&running, &same), (vec![], vec![], vec![]));
    }

    #[test]
    fn a_change_of_bfd_waits_for_a_restart() {
        let bfd = "bfd = true\n";
        let key =
            |key: &str| format!("{bfd}bfd-auth-type = \"keyed-sha1\"\nbfd-auth-key = \"{key}\"\n");
        let with = |options: &str| format!("{HEAD}{PEER}{options}");
        let waits = (vec![], vec![], strings(&["neighbor 10.0.0.2"]));
        assert_eq!(reload(&running(&with("")), &with(bfd)), waits);
        assert_eq!(reload(&running(&with(bfd)), &with("")), waits);
        let keyed = running(&with(&key("one")));
        assert_eq!(reload(&keyed, &with(&key("two"))), waits);
        assert_eq!(reload(&keyed, &with(&key("one"))), (vec![], vec![], vec![]));
        let removed = strings(&["BFD for the removed neighbor 10.0.0.2"]);
        assert_eq!(
            reload(&keyed, HEAD),
            (vec![], strings(&["10.0.0.2"]), removed)
        );
        // A new neighbour comes without it, and that is said again at every reload.
        let mut running = running(HEAD);
        let added = (
            strings(&["10.0.0.2"]),
            vec![],
            strings(&["BFD for the new neighbor 10.0.0.2"]),
        );
        assert_eq!(reload(&running, &with(bfd)), added);
        follow(&mut running, &with(bfd));
        assert_eq!(reload(&running, &with(bfd)), waits);
        assert_eq!(reload(&running, &with("")), (vec![], vec![], vec![]));
    }

    #[test]
    fn what_bgp_takes_from_other_sections_waits_for_a_restart() {
        let bgp = format!("{HEAD}{PEER}");
        let restart = |old: &str, new: &str| reload(&running(old), new).2;
        let other_id = bgp.replacen("10.0.0.1", "10.0.0.9", 1);
        assert_eq!(
            restart(&bgp, &other_id),
            strings(&["[bgp] or the router-id"])
        );
        // Its own router ID hides the one at the top.
        let own = |text: &str| text.replace("[bgp]\n", "[bgp]\nrouter-id = \"10.0.0.7\"\n");
        assert_eq!(restart(&own(&bgp), &own(&other_id)), Vec::<String>::new());
        let export = |action| format!("{bgp}[export]\nbgp = \"out\"\n{}", filter(action));
        assert_eq!(
            restart(&export("accept"), &export("reject")),
            strings(&["the filter of [export] bgp"])
        );
        let vrf = format!("{bgp}[[vrf]]\nname = \"red\"\ntable = 100\n");
        let target = |rt: &str| format!("{vrf}rt-import = [\"65000:{rt}\"]\n");
        assert_eq!(restart(&target("1"), &target("2")), strings(&["[[vrf]]"]));
        // BGP has nothing to do with this one.
        assert_eq!(restart(&bgp, &vrf), Vec::<String>::new());
        let within = |table: &str| {
            vrf.replace("100", table)
                .replace("[bgp]\n", "[bgp]\nvrf = \"red\"\n")
        };
        assert_eq!(
            restart(&within("100"), &within("101")),
            strings(&["[[vrf]]"])
        );
    }

    #[test]
    fn a_changed_bgp_section_waits_for_a_restart() {
        let running_bgp = running(&format!("{HEAD}{PEER}"));
        let network = format!("{HEAD}network = [\"10.9.0.0/16\"]\n{PEER}");
        assert_eq!(
            reload(&running_bgp, &network).2,
            strings(&["[bgp] or the router-id"])
        );
        let off = format!("{HEAD}{PEER}").replace("true", "false");
        let disabled = (vec![], vec![], strings(&["BGP is disabled"]));
        assert_eq!(reload(&running_bgp, &off), disabled);
        let enabled = (vec![], vec![], strings(&["BGP is enabled"]));
        assert_eq!(reload(&running(&off), &format!("{HEAD}{PEER}")), enabled);
        assert_eq!(reload(&running(&off), &off), (vec![], vec![], vec![]));
    }
}

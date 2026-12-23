//! What a configuration reload changes in BGP: neighbours come and go, and every other
//! change waits for a restart of wren. That is said in the log, so that nobody relies on
//! a filter that is not in force.

use std::collections::HashMap;
use std::net::IpAddr;

use crate::bgp::{BgpPeerCfg, BgpReconfig};

/// The BGP configuration the running engine works with.
pub struct Running {
    /// `[bgp]` without its neighbours, or `None` if BGP was not enabled at start.
    global: Option<wren_config::Bgp>,
    /// The neighbours as they were when their sessions were set up.
    peers: HashMap<IpAddr, BgpPeerCfg>,
}

/// What a reload asks of the running engine.
pub struct Changes {
    /// The neighbours to add and to remove.
    pub neighbors: BgpReconfig,
    /// What has changed and stays as it was until wren is restarted.
    pub needs_restart: Vec<String>,
}

/// `[bgp]` without its neighbours, or `None` if it is not enabled.
fn global(bgp: Option<&wren_config::Bgp>) -> Option<wren_config::Bgp> {
    let bgp = bgp.filter(|b| b.enabled)?;
    Some(wren_config::Bgp {
        neighbor: Vec::new(),
        ..bgp.clone()
    })
}

impl Running {
    /// The engine was started with `bgp` and its resolved neighbours.
    pub fn new(bgp: Option<&wren_config::Bgp>, peers: Vec<BgpPeerCfg>) -> Self {
        Self {
            global: global(bgp),
            peers: peers.into_iter().map(|p| (p.addr, p)).collect(),
        }
    }

    /// Compare with a configuration that was read anew.
    pub fn changes(&self, bgp: Option<&wren_config::Bgp>, peers: &[BgpPeerCfg]) -> Changes {
        let new_global = global(bgp);
        let mut changes = Changes {
            neighbors: BgpReconfig {
                add: Vec::new(),
                remove: Vec::new(),
            },
            needs_restart: Vec::new(),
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
            (Some(old), Some(new)) if old != new => needs_restart.push("[bgp]".into()),
            (Some(_), Some(_)) => {}
        }
        for peer in peers {
            match self.peers.get(&peer.addr) {
                None => changes.neighbors.add.push(peer.clone()),
                Some(old) if old != peer => {
                    needs_restart.push(format!("neighbor {}", peer.addr));
                }
                Some(_) => {}
            }
        }
        let gone = |addr: &&IpAddr| !peers.iter().any(|p| p.addr == **addr);
        changes.neighbors.remove = self.peers.keys().filter(gone).copied().collect();
        changes
    }

    /// The engine has taken over `neighbors`.
    pub fn follow(&mut self, add: Vec<BgpPeerCfg>, remove: &[IpAddr]) {
        self.peers.retain(|addr, _| !remove.contains(addr));
        self.peers.extend(add.into_iter().map(|p| (p.addr, p)));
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

    fn read(text: &str) -> (wren_config::Config, Vec<BgpPeerCfg>) {
        let cfg: wren_config::Config = wren_config::Config::from_toml(text).unwrap();
        let by_name = crate::compile_named_filters(&cfg).unwrap();
        let peers = match &cfg.bgp {
            Some(bgp) => crate::build_bgp_config(&cfg, bgp, &by_name).unwrap().peers,
            None => Vec::new(),
        };
        (cfg, peers)
    }

    fn running(text: &str) -> Running {
        let (cfg, peers) = read(text);
        Running::new(cfg.bgp.as_ref(), peers)
    }

    /// The neighbours added and removed, and what waits for a restart.
    fn reload(running: &Running, text: &str) -> (Vec<String>, Vec<String>, Vec<String>) {
        let (cfg, peers) = read(text);
        let changes = running.changes(cfg.bgp.as_ref(), &peers);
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
        running.follow(read(&both).1.split_off(1), &[]);
        assert_eq!(reload(&running, &both), (vec![], vec![], vec![]));
        assert_eq!(
            reload(&running, &format!("{HEAD}{OTHER}")),
            (vec![], strings(&["10.0.0.2"]), vec![])
        );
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
    fn a_changed_bgp_section_waits_for_a_restart() {
        let running_bgp = running(&format!("{HEAD}{PEER}"));
        let network = format!("{HEAD}network = [\"10.9.0.0/16\"]\n{PEER}");
        assert_eq!(reload(&running_bgp, &network).2, strings(&["[bgp]"]));
        let off = format!("{HEAD}{PEER}").replace("true", "false");
        let disabled = (vec![], vec![], strings(&["BGP is disabled"]));
        assert_eq!(reload(&running_bgp, &off), disabled);
        let enabled = (vec![], vec![], strings(&["BGP is enabled"]));
        assert_eq!(reload(&running(&off), &format!("{HEAD}{PEER}")), enabled);
        assert_eq!(reload(&running(&off), &off), (vec![], vec![], vec![]));
    }
}

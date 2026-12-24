//! # BGP/MPLS IP VPNs — the VPN-IPv4 control plane (RFC 4364)
//!
//! The BGP task's VPNv4 half: what a `[[vrf]]` exports to VPNv4 peers and what it
//! imports from them. The wire codec and the best-path tables live in `wren-bgp`
//! ([`wren_bgp::vpn`], [`wren_bgp::vpn_rib`]); this module binds them to the
//! daemon's VRFs, the router RIB and the `show` / `monitor` surfaces.
//!
//! ## Export
//!
//! A VRF with `vpn-export` gets a redistribution target of its own, scoped to its
//! kernel table: the router hands it the VRF's best routes of the listed source
//! protocols, and each becomes a VPN-IPv4 route — the VRF's Route Distinguisher, its
//! `rt-export` Route Targets, and the VRF's label (one label per VRF). The BGP
//! sessions that negotiated VPNv4 advertise it with next-hop-self.
//!
//! ## Import
//!
//! A received VPN-IPv4 route enters the VPN table ([`VpnRib`], best path per
//! `(RD, prefix)`). Every VRF whose `rt-import` meets the route's Route Targets
//! admits the best path, strips the RD, and selects one route per IPv4 prefix
//! ([`VrfImportTable`]). The selection becomes an ordinary BGP route in that VRF's
//! table, via the advertised next hop, under the [`VPN_IMPORT_SOURCE`]
//! discriminator — **RIB-only** unless the VRF sets `vpn-install`, because forwarding
//! it correctly means pushing the label, and wren has no MPLS dataplane. RIB-only
//! routes are still selected, shown (`show routes` marks them `rib-only`) and
//! streamed on `monitor vpnv4` for a dataplane that does.
//!
//! ## Labels
//!
//! Control-plane only: a VRF's label is what wren advertises and reports, and what
//! a dataplane consuming `monitor vpnv4` would bind to a pop-and-lookup in the VRF's
//! table. Explicit `vpn-label`s are kept; every other exporting VRF takes the lowest
//! free label from 16 upwards, in configuration order ([`allocate_labels`]).

use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;
use std::net::IpAddr;

use anyhow::{Context, Result};
use tokio::sync::mpsc;
use tracing::{debug, info};
use wren_bgp::decision::Path;
use wren_bgp::ext_community::{format_route_target, is_route_target, parse_route_target};
use wren_bgp::vpn::{Rd, VpnKey, VpnNlri, FIRST_UNRESERVED_LABEL, MAX_LABEL};
use wren_bgp::vpn_rib::{ImportChange, Imported, VpnEntry, VpnRib, VpnRibEvent, VrfImportTable};
use wren_core::{NextHop, Prefix, Protocol, Route, RouteDistinguisher};

use crate::monitor::{fanout as fanout_monitor, Feed, Subscriber};
use crate::router::{Redistribution, RouteUpdate};

/// The router-RIB source discriminator of a route imported from VPNv4 into a VRF.
/// BGP's own unicast routes use source 0; keeping the imports apart means a BGP
/// instance running *in* an importing VRF never has a unicast route and an imported
/// one overwrite each other (ASCII "VPN4").
pub const VPN_IMPORT_SOURCE: u64 = 0x5650_4e34;

/// How many live events a `monitor vpnv4` subscriber may fall behind before it is
/// dropped, as for the other monitor feeds.
pub(crate) const VPN_SUBSCRIBER_CAP: usize = 1024;

/// One VRF's part in VPNv4, resolved from its `[[vrf]]` block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VpnVrf {
    /// The VRF's name.
    pub name: String,
    /// Its kernel routing table.
    pub table: u32,
    /// Its Route Distinguisher; always set on an exporting VRF.
    pub rd: Option<Rd>,
    /// Route Targets admitting a received route into this VRF.
    pub rt_import: Vec<[u8; 8]>,
    /// Route Targets attached to every route this VRF exports.
    pub rt_export: Vec<[u8; 8]>,
    /// The VRF's label; `Some` exactly when it exports (`vpn-export`).
    pub label: Option<u32>,
    /// Whether imported routes are programmed into the kernel (`vpn-install`).
    pub install: bool,
}

impl VpnVrf {
    /// Whether this VRF exports routes to VPNv4.
    pub fn exports(&self) -> bool {
        self.label.is_some()
    }
}

/// The VPNv4 configuration: every VRF that takes part, in configuration order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VpnConfig {
    /// The participating VRFs.
    pub vrfs: Vec<VpnVrf>,
}

/// Whether a `[[vrf]]` block takes part in VPNv4 at all.
fn takes_part(v: &wren_config::VrfDef) -> bool {
    !v.rt_import.is_empty()
        || !v.rt_export.is_empty()
        || !v.vpn_export.is_empty()
        || v.vpn_label.is_some()
        || v.vpn_install
}

/// Parse a list of Route Targets, naming the VRF and key in the error.
fn parse_rts(vrf: &str, key: &str, list: &[String]) -> Result<Vec<[u8; 8]>> {
    list.iter()
        .map(|s| {
            parse_route_target(s).with_context(|| {
                format!(
                    "vrf {vrf:?}: {key} {s:?} is not a route target \
                     (expected asn:nn, a.b.c.d:nn or 4-octet-asn:nn)"
                )
            })
        })
        .collect()
}

/// Resolve the VPNv4 settings of every `[[vrf]]`, validating them: Route Targets
/// must parse; an exporting VRF needs an `rd` and at least one `rt-export`;
/// exporting VRFs need distinct RDs; `vpn-label` must be in 16..=1048575 and
/// unique. Labels are then allocated ([`allocate_labels`]).
pub fn build_vpn_config(vrfs: &[wren_config::VrfDef]) -> Result<VpnConfig> {
    let parts: Vec<&wren_config::VrfDef> = vrfs.iter().filter(|v| takes_part(v)).collect();
    let mut out = Vec::with_capacity(parts.len());
    let mut export_rds = HashSet::new();
    for v in &parts {
        let rd = match &v.rd {
            Some(s) => Some(Rd::from(RouteDistinguisher::parse(s).with_context(
                || format!("vrf {:?}: invalid route distinguisher {s:?}", v.name),
            )?)),
            None => None,
        };
        let rt_import = parse_rts(&v.name, "rt-import", &v.rt_import)?;
        let rt_export = parse_rts(&v.name, "rt-export", &v.rt_export)?;
        let exports = !v.vpn_export.is_empty();
        if exports {
            let rd = rd.with_context(|| {
                format!("vrf {:?}: vpn-export needs an `rd` to export with", v.name)
            })?;
            if rt_export.is_empty() {
                anyhow::bail!(
                    "vrf {:?}: vpn-export needs at least one `rt-export` (no VRF could import the routes otherwise)",
                    v.name
                );
            }
            if !export_rds.insert(rd) {
                anyhow::bail!(
                    "vrf {:?}: route distinguisher {rd} is already exported by another vrf",
                    v.name
                );
            }
        } else if v.vpn_label.is_some() {
            anyhow::bail!(
                "vrf {:?}: vpn-label is set but the vrf has no vpn-export",
                v.name
            );
        }
        out.push(VpnVrf {
            name: v.name.clone(),
            table: v.table,
            rd,
            rt_import,
            rt_export,
            label: None,
            install: v.vpn_install,
        });
    }
    let wanted: Vec<(bool, Option<u32>)> = parts
        .iter()
        .map(|v| (!v.vpn_export.is_empty(), v.vpn_label))
        .collect();
    let labels = allocate_labels(&wanted)?;
    for (vrf, label) in out.iter_mut().zip(labels) {
        vrf.label = label;
    }
    Ok(VpnConfig { vrfs: out })
}

/// Allocate one label per exporting VRF. `wanted` lists, per VRF in configuration
/// order, whether it exports and its explicit `vpn-label`. Explicit labels are kept
/// (they must be unreserved — 16..=1048575 — and distinct); every other exporting
/// VRF takes the lowest label from 16 upwards that no VRF holds. A VRF that does not
/// export gets `None`.
pub fn allocate_labels(wanted: &[(bool, Option<u32>)]) -> Result<Vec<Option<u32>>> {
    let mut taken = HashSet::new();
    for &(_, explicit) in wanted {
        if let Some(label) = explicit {
            if !(FIRST_UNRESERVED_LABEL..=MAX_LABEL).contains(&label) {
                anyhow::bail!(
                    "vpn-label {label} is outside the unreserved range {FIRST_UNRESERVED_LABEL}..={MAX_LABEL}"
                );
            }
            if !taken.insert(label) {
                anyhow::bail!("vpn-label {label} is used by more than one vrf");
            }
        }
    }
    let mut next = FIRST_UNRESERVED_LABEL;
    let mut out = Vec::with_capacity(wanted.len());
    for &(exports, explicit) in wanted {
        if !exports {
            out.push(None);
            continue;
        }
        if let Some(label) = explicit {
            out.push(Some(label));
            continue;
        }
        while taken.contains(&next) {
            next += 1;
        }
        taken.insert(next);
        out.push(Some(next));
    }
    Ok(out)
}

/// One exported VPN-IPv4 route, as the sessions advertise it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VpnAdvert {
    /// The labeled, RD-qualified prefix.
    pub nlri: VpnNlri,
    /// COMMUNITIES the source route carried (e.g. set by a filter).
    pub communities: Vec<u32>,
    /// LARGE_COMMUNITY tags the source route carried.
    pub large_communities: Vec<(u32, u32, u32)>,
    /// The VRF's export Route Targets, then any extended community the source
    /// route carried.
    pub ext_communities: Vec<[u8; 8]>,
}

/// What a local export change asks of the VPNv4 sessions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VpnOut {
    /// Advertise (or re-advertise) this route.
    Advertise(VpnAdvert),
    /// Withdraw this route.
    Withdraw(VpnNlri),
}

/// One change on the VPNv4 monitor feed (`wren monitor vpnv4`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VpnEvent {
    /// A VRF's own label binding: traffic arriving with `label` belongs to this VRF
    /// (snapshot only — bindings come from the configuration).
    Local {
        /// The VRF's name.
        vrf: String,
        /// Its kernel table.
        table: u32,
        /// Its Route Distinguisher.
        rd: Rd,
        /// Its label.
        label: u32,
    },
    /// `prefix` in the VRF is reached through this imported VPN route.
    Import {
        /// The importing VRF's name.
        vrf: String,
        /// Its kernel table.
        table: u32,
        /// The IPv4 prefix.
        prefix: Prefix,
        /// The RD of the VPN route selected for it.
        rd: Rd,
        /// The label to push towards the next hop.
        label: u32,
        /// The advertising PE (the BGP next hop).
        next_hop: IpAddr,
        /// The route's Route Targets.
        rts: Vec<[u8; 8]>,
        /// Whether wren also programs it into the kernel (`vpn-install`).
        installed: bool,
    },
    /// The VRF imports nothing for `prefix` any more.
    ImportWithdraw {
        /// The VRF's name.
        vrf: String,
        /// Its kernel table.
        table: u32,
        /// The IPv4 prefix.
        prefix: Prefix,
    },
    /// The snapshot is complete; everything after this is live.
    EndOfDump,
}

/// A request to subscribe to the VPNv4 monitor feed.
pub struct VpnSubscribe {
    /// Where to deliver the snapshot and live events (see [`VPN_SUBSCRIBER_CAP`]).
    pub events: mpsc::Sender<Feed<VpnEvent>>,
}

/// The channels the BGP task reads for VPNv4 besides its own.
pub struct VpnChannels {
    /// Each exporting VRF's redistribution, tagged with the VRF's table.
    pub redist: mpsc::Receiver<(u32, Redistribution)>,
    /// New `monitor vpnv4` subscribers.
    pub subscribes: mpsc::Receiver<VpnSubscribe>,
}

/// The VPNv4 state the BGP task owns.
pub struct VpnState {
    cfg: VpnConfig,
    rib: VpnRib,
    /// One import view per VRF, parallel to `cfg.vrfs`.
    imports: Vec<VrfImportTable>,
    /// The routes this speaker exports, by `(RD, prefix)`.
    exported: BTreeMap<VpnKey, VpnAdvert>,
    subscribers: Vec<Subscriber<VpnEvent>>,
}

impl VpnState {
    /// Empty state for `cfg`.
    pub fn new(cfg: VpnConfig) -> Self {
        let imports = cfg
            .vrfs
            .iter()
            .map(|v| VrfImportTable::new(v.rt_import.clone()))
            .collect();
        Self {
            cfg,
            rib: VpnRib::new(),
            imports,
            exported: BTreeMap::new(),
            subscribers: Vec::new(),
        }
    }

    /// Every exported route, for a session that just came up.
    pub fn exported(&self) -> Vec<VpnAdvert> {
        self.exported.values().cloned().collect()
    }

    /// Fold one redistribution change of the VRF using kernel `table` into the
    /// export set, returning what the sessions must send, if anything.
    pub fn local(&mut self, table: u32, r: Redistribution) -> Option<VpnOut> {
        let vrf = self.cfg.vrfs.iter().find(|v| v.table == table)?;
        let (rd, label) = (vrf.rd?, vrf.label?);
        match r {
            Redistribution::Announce(route) => {
                if !route.prefix.is_ipv4() {
                    debug!(vrf = %vrf.name, prefix = %route.prefix, "VPNv4 export skips an IPv6 route (VPNv6 is not supported)");
                    return None;
                }
                let nlri = VpnNlri {
                    rd,
                    prefix: route.prefix,
                    label,
                };
                let mut ext = vrf.rt_export.clone();
                for c in route.ext_communities {
                    if !ext.contains(&c) {
                        ext.push(c);
                    }
                }
                let advert = VpnAdvert {
                    nlri,
                    communities: route.communities,
                    large_communities: route.large_communities,
                    ext_communities: ext,
                };
                if self.exported.get(&nlri.key()) == Some(&advert) {
                    return None;
                }
                debug!(vrf = %vrf.name, route = %nlri, "VPNv4 export");
                self.exported.insert(nlri.key(), advert.clone());
                Some(VpnOut::Advertise(advert))
            }
            Redistribution::Withdraw(prefix) => {
                let gone = self.exported.remove(&VpnKey { rd, prefix })?;
                debug!(vrf = %vrf.name, route = %gone.nlri, "VPNv4 export withdrawn");
                Some(VpnOut::Withdraw(gone.nlri))
            }
        }
    }

    /// A peer advertised `nlri` with `path` (whose next hop is the advertised one).
    /// Returns the router updates for every VRF whose import changed.
    pub fn received(&mut self, peer: IpAddr, nlri: VpnNlri, path: Path) -> Vec<RouteUpdate> {
        let entry = VpnEntry {
            next_hop: path.next_hop,
            label: nlri.label,
            path,
        };
        match self.rib.update(peer, nlri.key(), entry) {
            Some(ev) => self.fold(&ev),
            None => Vec::new(),
        }
    }

    /// A peer withdrew `key`.
    pub fn withdrawn(&mut self, peer: IpAddr, key: VpnKey) -> Vec<RouteUpdate> {
        match self.rib.withdraw(peer, key) {
            Some(ev) => self.fold(&ev),
            None => Vec::new(),
        }
    }

    /// Every VPN route `peer` currently offers — what a graceful-restart helper
    /// keeps as stale while the peer restarts.
    pub fn keys_from(&self, peer: IpAddr) -> Vec<VpnKey> {
        self.rib.keys_from(peer)
    }

    /// A peer's session went down (or it was de-configured): drop everything it
    /// advertised, from the VPN table and every VRF that imported it.
    pub fn peer_down(&mut self, peer: IpAddr) -> Vec<RouteUpdate> {
        let events = self.rib.withdraw_peer(peer);
        events.iter().flat_map(|ev| self.fold(ev)).collect()
    }

    /// Fold one VPN table change into every VRF's import view, returning the
    /// router updates and telling the monitor subscribers.
    fn fold(&mut self, ev: &VpnRibEvent) -> Vec<RouteUpdate> {
        let mut out = Vec::new();
        for (vrf, view) in self.cfg.vrfs.iter().zip(self.imports.iter_mut()) {
            let Some(change) = view.apply(ev) else {
                continue;
            };
            let (update, event) = import_effect(vrf, &change);
            match &change {
                ImportChange::Selected { prefix, route } => {
                    info!(vrf = %vrf.name, %prefix, rd = %route.rd, label = route.entry.label, nh = %route.entry.next_hop, "VPNv4 route imported");
                }
                ImportChange::Gone { prefix } => {
                    info!(vrf = %vrf.name, %prefix, "VPNv4 import withdrawn");
                }
            }
            fanout_monitor(&mut self.subscribers, event);
            out.push(update);
        }
        out
    }

    /// Register a `monitor vpnv4` subscriber: the label bindings and the current
    /// imports, an end-of-dump marker, then live changes.
    pub fn subscribe(&mut self, sub: VpnSubscribe) {
        let mut snapshot = Vec::new();
        for vrf in &self.cfg.vrfs {
            if let (Some(rd), Some(label)) = (vrf.rd, vrf.label) {
                snapshot.push(VpnEvent::Local {
                    vrf: vrf.name.clone(),
                    table: vrf.table,
                    rd,
                    label,
                });
            }
        }
        for (vrf, view) in self.cfg.vrfs.iter().zip(&self.imports) {
            for (prefix, route) in view.iter() {
                snapshot.push(import_event(vrf, *prefix, route));
            }
        }
        snapshot.push(VpnEvent::EndOfDump);
        self.subscribers
            .push(Subscriber::spawn(snapshot, sub.events, VPN_SUBSCRIBER_CAP));
    }

    /// `show bgp vpnv4`: the exported routes, then the best received path per
    /// `(RD, prefix)` with the VRFs that import it.
    pub fn render(&self) -> String {
        let mut out = String::new();
        for (key, advert) in &self.exported {
            let vrf = self
                .cfg
                .vrfs
                .iter()
                .find(|v| v.rd == Some(key.rd))
                .map_or("-", |v| v.name.as_str());
            let _ = writeln!(
                out,
                "rd {} prefix {} label {} local vrf {} rt {}",
                key.rd,
                key.prefix,
                advert.nlri.label,
                vrf,
                render_rts(&advert.ext_communities),
            );
        }
        for (key, entry) in self.rib.iter_best() {
            let into: Vec<&str> = self
                .cfg
                .vrfs
                .iter()
                .zip(&self.imports)
                .filter(|(_, view)| view.get(&key.prefix).is_some_and(|r| r.rd == key.rd))
                .map(|(v, _)| v.name.as_str())
                .collect();
            let _ = writeln!(
                out,
                "rd {} prefix {} label {} nh {} from {} rt {} vrf {}",
                key.rd,
                key.prefix,
                entry.label,
                entry.next_hop,
                entry.path.peer_addr,
                render_rts(&entry.path.ext_communities),
                if into.is_empty() {
                    "-".to_string()
                } else {
                    into.join(",")
                },
            );
        }
        if out.is_empty() {
            "no vpnv4 routes\n".to_string()
        } else {
            out
        }
    }

    /// `show bgp vpnv4 vrf`: each participating VRF's VPN settings and the routes
    /// it imports.
    pub fn render_vrfs(&self) -> String {
        if self.cfg.vrfs.is_empty() {
            return "no vpnv4 vrfs\n".to_string();
        }
        let mut out = String::new();
        for (vrf, view) in self.cfg.vrfs.iter().zip(&self.imports) {
            let _ = writeln!(
                out,
                "vrf {} table {} rd {} label {} rt-import {} rt-export {} install {}",
                vrf.name,
                vrf.table,
                vrf.rd.map_or("-".to_string(), |rd| rd.to_string()),
                vrf.label.map_or("-".to_string(), |l| l.to_string()),
                render_rts(&vrf.rt_import),
                render_rts(&vrf.rt_export),
                yes_no(vrf.install),
            );
            for (prefix, route) in view.iter() {
                let _ = writeln!(
                    out,
                    "  {prefix} rd {} label {} nh {} rt {} installed {}",
                    route.rd,
                    route.entry.label,
                    route.entry.next_hop,
                    render_rts(&route.entry.path.ext_communities),
                    yes_no(vrf.install),
                );
            }
        }
        out
    }
}

/// The router update and the monitor event for one change to a VRF's import.
fn import_effect(vrf: &VpnVrf, change: &ImportChange) -> (RouteUpdate, VpnEvent) {
    match change {
        ImportChange::Selected { prefix, route } => (
            RouteUpdate::Announce(imported_route(vrf, *prefix, route)),
            import_event(vrf, *prefix, route),
        ),
        ImportChange::Gone { prefix } => (
            RouteUpdate::Withdraw {
                table: vrf.table,
                prefix: *prefix,
                protocol: Protocol::Bgp,
                source: VPN_IMPORT_SOURCE,
            },
            VpnEvent::ImportWithdraw {
                vrf: vrf.name.clone(),
                table: vrf.table,
                prefix: *prefix,
            },
        ),
    }
}

/// The router-RIB route an imported VPN route becomes in `vrf`: a BGP route in the
/// VRF's table via the advertised next hop, RIB-only unless the VRF installs.
fn imported_route(vrf: &VpnVrf, prefix: Prefix, route: &Imported) -> Route {
    let mut r = Route::new(
        prefix,
        Protocol::Bgp,
        vec![NextHop::via(route.entry.next_hop)],
        route.entry.path.as_path_len() as u32,
    )
    .with_table(vrf.table)
    .with_rib_only(!vrf.install);
    r.source = VPN_IMPORT_SOURCE;
    r.communities = route.entry.path.communities.clone();
    r.large_communities = route.entry.path.large_communities.clone();
    r.ext_communities = route.entry.path.ext_communities.clone();
    r
}

fn import_event(vrf: &VpnVrf, prefix: Prefix, route: &Imported) -> VpnEvent {
    VpnEvent::Import {
        vrf: vrf.name.clone(),
        table: vrf.table,
        prefix,
        rd: route.rd,
        label: route.entry.label,
        next_hop: route.entry.next_hop,
        rts: route
            .entry
            .path
            .ext_communities
            .iter()
            .copied()
            .filter(|c| is_route_target(*c))
            .collect(),
        installed: vrf.install,
    }
}

/// The Route Targets among `communities`, comma-joined (`-` if none).
fn render_rts(communities: &[[u8; 8]]) -> String {
    let rts: Vec<String> = communities
        .iter()
        .filter(|c| is_route_target(**c))
        .map(|c| format_route_target(*c))
        .collect();
    if rts.is_empty() {
        "-".to_string()
    } else {
        rts.join(",")
    }
}

fn yes_no(b: bool) -> &'static str {
    if b {
        "yes"
    } else {
        "no"
    }
}

/// Render one VPNv4 monitor event as its wire line:
///
/// ```text
/// + vpnv4 local vrf <name> table <t> rd <rd> label <n>
/// + vpnv4 import vrf <name> table <t> prefix <p> rd <rd> label <n> nh <ip> rt <rt>[,<rt>…] install yes|no
/// - vpnv4 import vrf <name> table <t> prefix <p>
/// % end-of-dump
/// ```
///
/// Everything after the record kind (`local` / `import`) is keyword/value pairs, so
/// a consumer can read pairs by keyword and a field added later does not break it.
pub fn format_vpn_event(event: &VpnEvent) -> String {
    match event {
        VpnEvent::Local {
            vrf,
            table,
            rd,
            label,
        } => format!("+ vpnv4 local vrf {vrf} table {table} rd {rd} label {label}\n"),
        VpnEvent::Import {
            vrf,
            table,
            prefix,
            rd,
            label,
            next_hop,
            rts,
            installed,
        } => format!(
            "+ vpnv4 import vrf {vrf} table {table} prefix {prefix} rd {rd} label {label} nh {next_hop} rt {} install {}\n",
            render_rts(rts),
            yes_no(*installed),
        ),
        VpnEvent::ImportWithdraw { vrf, table, prefix } => {
            format!("- vpnv4 import vrf {vrf} table {table} prefix {prefix}\n")
        }
        VpnEvent::EndOfDump => "% end-of-dump\n".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use wren_bgp::attr::{AsPathSegment, Origin};

    fn rt(s: &str) -> [u8; 8] {
        parse_route_target(s).unwrap()
    }

    fn rd(s: &str) -> Rd {
        RouteDistinguisher::parse(s).unwrap().into()
    }

    fn p(s: &str) -> Prefix {
        s.parse().unwrap()
    }

    fn vrf_def(name: &str, table: u32) -> wren_config::VrfDef {
        wren_config::VrfDef {
            name: name.to_string(),
            table,
            ..Default::default()
        }
    }

    /// Two VRFs: blue exports (RD 65001:1, RT 65000:100) and imports 65000:100;
    /// red only imports 65000:200.
    fn two_vrfs() -> VpnConfig {
        let mut blue = vrf_def("blue", 100);
        blue.rd = Some("65001:1".into());
        blue.rt_import = vec!["65000:100".into()];
        blue.rt_export = vec!["65000:100".into()];
        blue.vpn_export = vec!["static".into()];
        let mut red = vrf_def("red", 200);
        red.rt_import = vec!["rt:65000:200".into()];
        build_vpn_config(&[blue, red, vrf_def("plain", 300)]).unwrap()
    }

    fn path(peer: [u8; 4], local_pref: u32, rts: &[&str]) -> Path {
        let ip = IpAddr::V4(Ipv4Addr::from(peer));
        Path {
            origin: Origin::Igp,
            as_path: vec![AsPathSegment::Sequence(vec![65002])],
            next_hop: ip,
            next_hop_iface: None,
            local_pref,
            med: 0,
            from_ebgp: false,
            from_confed: false,
            peer_as: 65000,
            igp_metric: 0,
            peer_id: Ipv4Addr::from(peer),
            peer_addr: ip,
            from_client: false,
            originator_id: None,
            cluster_list: vec![],
            communities: vec![],
            large_communities: vec![],
            ext_communities: rts.iter().map(|s| rt(s)).collect(),
            srv6_sid: None,
            otc: None,
            pass_through: vec![],
        }
    }

    fn nlri(rd_s: &str, prefix: &str, label: u32) -> VpnNlri {
        VpnNlri {
            rd: rd(rd_s),
            prefix: p(prefix),
            label,
        }
    }

    const PEER: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

    #[test]
    fn config_resolves_only_participating_vrfs_and_allocates_labels() {
        let cfg = two_vrfs();
        assert_eq!(cfg.vrfs.len(), 2, "a VRF with no VPN keys takes no part");
        let blue = &cfg.vrfs[0];
        assert_eq!(blue.rd, Some(rd("65001:1")));
        assert_eq!(blue.rt_export, vec![rt("65000:100")]);
        assert_eq!(blue.label, Some(16));
        assert!(!blue.install);
        // An import-only VRF has no label.
        assert_eq!(cfg.vrfs[1].label, None);
        assert_eq!(cfg.vrfs[1].rt_import, vec![rt("65000:200")]);
    }

    #[test]
    fn labels_keep_explicit_values_and_fill_the_lowest_free() {
        let got = allocate_labels(&[
            (true, None),
            (true, Some(16)),
            (false, None),
            (true, None),
            (true, Some(1000)),
        ])
        .unwrap();
        assert_eq!(got, vec![Some(17), Some(16), None, Some(18), Some(1000)]);
        assert!(allocate_labels(&[(true, Some(15))]).is_err());
        assert!(allocate_labels(&[(true, Some(MAX_LABEL + 1))]).is_err());
        assert!(allocate_labels(&[(true, Some(20)), (true, Some(20))]).is_err());
    }

    #[test]
    fn config_validation_names_the_problem() {
        let err = |v: wren_config::VrfDef| build_vpn_config(&[v]).unwrap_err().to_string();
        let mut bad_rt = vrf_def("blue", 100);
        bad_rt.rt_import = vec!["ro:65000:1".into()];
        assert!(err(bad_rt).contains("rt-import"));
        let mut no_rd = vrf_def("blue", 100);
        no_rd.vpn_export = vec!["static".into()];
        no_rd.rt_export = vec!["65000:1".into()];
        assert!(err(no_rd).contains("needs an `rd`"));
        let mut no_rt = vrf_def("blue", 100);
        no_rt.vpn_export = vec!["static".into()];
        no_rt.rd = Some("65000:1".into());
        assert!(err(no_rt).contains("rt-export"));
        let mut label_only = vrf_def("blue", 100);
        label_only.vpn_label = Some(100);
        assert!(err(label_only).contains("no vpn-export"));
        // Two exporting VRFs may not share an RD.
        let mk = |name: &str, table| {
            let mut v = vrf_def(name, table);
            v.rd = Some("65000:1".into());
            v.rt_export = vec!["65000:1".into()];
            v.vpn_export = vec!["static".into()];
            v
        };
        let e = build_vpn_config(&[mk("a", 1), mk("b", 2)])
            .unwrap_err()
            .to_string();
        assert!(e.contains("already exported"), "{e}");
    }

    #[test]
    fn export_carries_rd_route_targets_and_label() {
        let mut vpn = VpnState::new(two_vrfs());
        let route = Route::new(p("10.1.0.0/24"), Protocol::Static, vec![], 0).with_table(100);
        let out = vpn.local(100, Redistribution::Announce(route.clone()));
        let Some(VpnOut::Advertise(advert)) = out else {
            panic!("expected an advertisement, got {out:?}");
        };
        assert_eq!(advert.nlri, nlri("65001:1", "10.1.0.0/24", 16));
        assert_eq!(advert.ext_communities, vec![rt("65000:100")]);
        assert_eq!(vpn.exported(), vec![advert.clone()]);
        // The identical announcement again changes nothing.
        assert_eq!(vpn.local(100, Redistribution::Announce(route)), None);
        // A non-exporting VRF's table, and an unknown table, export nothing.
        let red = Route::new(p("10.2.0.0/24"), Protocol::Static, vec![], 0).with_table(200);
        assert_eq!(vpn.local(200, Redistribution::Announce(red)), None);
        assert_eq!(
            vpn.local(999, Redistribution::Withdraw(p("10.1.0.0/24"))),
            None
        );
        // Withdrawal names the route that was exported.
        assert_eq!(
            vpn.local(100, Redistribution::Withdraw(p("10.1.0.0/24"))),
            Some(VpnOut::Withdraw(advert.nlri))
        );
        assert!(vpn.exported().is_empty());
        assert_eq!(
            vpn.local(100, Redistribution::Withdraw(p("10.1.0.0/24"))),
            None
        );
    }

    #[test]
    fn import_goes_into_the_matching_vrf_only() {
        let mut vpn = VpnState::new(two_vrfs());
        let updates = vpn.received(
            PEER,
            nlri("65002:1", "10.99.0.0/24", 17),
            path([10, 0, 0, 2], 100, &["65000:100"]),
        );
        assert_eq!(updates.len(), 1, "blue imports, red does not");
        let RouteUpdate::Announce(route) = &updates[0] else {
            panic!("expected an announce");
        };
        assert_eq!(route.table, 100);
        assert_eq!(route.prefix, p("10.99.0.0/24"));
        assert_eq!(route.protocol, Protocol::Bgp);
        assert_eq!(route.source, VPN_IMPORT_SOURCE);
        assert_eq!(route.nexthops, vec![NextHop::via(PEER)]);
        assert!(route.rib_only, "imports are RIB-only without vpn-install");

        // A route for red's RT lands in red (table 200) and not in blue.
        let updates = vpn.received(
            PEER,
            nlri("65002:2", "10.98.0.0/24", 18),
            path([10, 0, 0, 2], 100, &["65000:200"]),
        );
        assert!(matches!(&updates[..], [RouteUpdate::Announce(r)] if r.table == 200));
        // A route no VRF imports is held in the VPN table but goes nowhere.
        assert!(vpn
            .received(
                PEER,
                nlri("65002:3", "10.97.0.0/24", 19),
                path([10, 0, 0, 2], 100, &["65000:999"])
            )
            .is_empty());
        let shown = vpn.render();
        assert!(shown.contains("rd 65002:3 prefix 10.97.0.0/24 label 19 nh 10.0.0.2 from 10.0.0.2 rt 65000:999 vrf -"), "{shown}");
        assert!(shown.contains("rd 65002:1 prefix 10.99.0.0/24 label 17 nh 10.0.0.2 from 10.0.0.2 rt 65000:100 vrf blue"), "{shown}");
        let vrfs = vpn.render_vrfs();
        assert!(vrfs.contains("vrf blue table 100 rd 65001:1 label 16 rt-import 65000:100 rt-export 65000:100 install no"), "{vrfs}");
        assert!(
            vrfs.contains(
                "  10.99.0.0/24 rd 65002:1 label 17 nh 10.0.0.2 rt 65000:100 installed no"
            ),
            "{vrfs}"
        );
        assert!(
            vrfs.contains(
                "vrf red table 200 rd - label - rt-import 65000:200 rt-export - install no"
            ),
            "{vrfs}"
        );
    }

    #[test]
    fn a_route_matching_two_vrfs_is_imported_into_both_and_withdrawn_from_both() {
        let mut vpn = VpnState::new(two_vrfs());
        let n = nlri("65002:1", "10.99.0.0/24", 17);
        let updates = vpn.received(
            PEER,
            n,
            path([10, 0, 0, 2], 100, &["65000:100", "65000:200"]),
        );
        let tables: Vec<u32> = updates
            .iter()
            .map(|u| match u {
                RouteUpdate::Announce(r) => r.table,
                RouteUpdate::Withdraw { table, .. } => *table,
                other => panic!("unexpected {other:?}"),
            })
            .collect();
        assert_eq!(tables, vec![100, 200]);
        let gone = vpn.withdrawn(PEER, n.key());
        assert_eq!(gone.len(), 2);
        for u in &gone {
            assert!(matches!(
                u,
                RouteUpdate::Withdraw { prefix, protocol: Protocol::Bgp, source: VPN_IMPORT_SOURCE, .. }
                    if *prefix == n.prefix
            ));
        }
        assert_eq!(vpn.render(), "no vpnv4 routes\n");
    }

    #[test]
    fn peer_down_withdraws_its_imports() {
        let mut vpn = VpnState::new(two_vrfs());
        vpn.received(
            PEER,
            nlri("65002:1", "10.99.0.0/24", 17),
            path([10, 0, 0, 2], 100, &["65000:100"]),
        );
        let other = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3));
        vpn.received(
            other,
            nlri("65003:1", "10.96.0.0/24", 20),
            path([10, 0, 0, 3], 100, &["65000:100"]),
        );
        let gone = vpn.peer_down(PEER);
        assert!(matches!(
            &gone[..],
            [RouteUpdate::Withdraw { table: 100, prefix, .. }] if *prefix == p("10.99.0.0/24")
        ));
        assert!(vpn.render_vrfs().contains("10.96.0.0/24"));
    }

    #[test]
    fn keys_from_lists_only_that_peers_routes() {
        let mut vpn = VpnState::new(two_vrfs());
        vpn.received(
            PEER,
            nlri("65002:1", "10.99.0.0/24", 17),
            path([10, 0, 0, 2], 100, &["65000:100"]),
        );
        let other = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3));
        vpn.received(
            other,
            nlri("65003:1", "10.96.0.0/24", 20),
            path([10, 0, 0, 3], 100, &["65000:100"]),
        );
        assert_eq!(
            vpn.keys_from(PEER),
            vec![nlri("65002:1", "10.99.0.0/24", 17).key()]
        );
    }

    #[test]
    fn install_knob_makes_imports_installable() {
        let mut cfg = two_vrfs();
        cfg.vrfs[0].install = true;
        let mut vpn = VpnState::new(cfg);
        let updates = vpn.received(
            PEER,
            nlri("65002:1", "10.99.0.0/24", 17),
            path([10, 0, 0, 2], 100, &["65000:100"]),
        );
        assert!(matches!(&updates[..], [RouteUpdate::Announce(r)] if !r.rib_only));
    }

    #[tokio::test]
    async fn monitor_replays_labels_and_imports_then_streams() {
        let mut vpn = VpnState::new(two_vrfs());
        vpn.received(
            PEER,
            nlri("65002:1", "10.99.0.0/24", 17),
            path([10, 0, 0, 2], 100, &["65000:100"]),
        );
        let (tx, mut rx) = mpsc::channel(16);
        vpn.subscribe(VpnSubscribe { events: tx });
        let mut lines = Vec::new();
        while let Some(Feed::Event(ev)) = rx.recv().await {
            let done = ev == VpnEvent::EndOfDump;
            lines.push(format_vpn_event(&ev));
            if done {
                break;
            }
        }
        assert_eq!(
            lines,
            vec![
                "+ vpnv4 local vrf blue table 100 rd 65001:1 label 16\n",
                "+ vpnv4 import vrf blue table 100 prefix 10.99.0.0/24 rd 65002:1 label 17 nh 10.0.0.2 rt 65000:100 install no\n",
                "% end-of-dump\n",
            ]
        );
        vpn.withdrawn(PEER, nlri("65002:1", "10.99.0.0/24", 0).key());
        let Some(Feed::Event(ev)) = rx.recv().await else {
            panic!("expected a live event");
        };
        assert_eq!(
            format_vpn_event(&ev),
            "- vpnv4 import vrf blue table 100 prefix 10.99.0.0/24\n"
        );
    }
}

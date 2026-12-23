//! Destinations that a routing protocol may not bring into the RIB: loopback,
//! multicast, IPv6 link-local and IPv4-mapped ones, and the unspecified address. None of
//! them can be routed to another router; a neighbour that announces one is misconfigured,
//! or wants our traffic. The router checks this in one place, for every protocol, and
//! BGP where an EVPN type-5 route enters an IP-VRF, because that one bypasses the RIB.
//! A static route is the operator's own business.
//!
//! `169.254.0.0/16` is link-local too (RFC 3927), but many tunnels are numbered from it,
//! and their networks are routed.

use std::collections::HashSet;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use tracing::{debug, warn};
use wren_core::{NextHop, Prefix, Protocol, Route};

/// How many sources get a warning of their own. The next hop comes from the network,
/// so without a limit a neighbour could fill the memory and the log.
const MAX_WARNED: usize = 64;

/// How long a source stays quiet after its warning. A neighbour that uses up
/// [`MAX_WARNED`] hides the others for no longer than this.
const WARN_INTERVAL: Duration = Duration::from_secs(3600);

/// The sources of refused routes that had a warning in the current interval.
pub(crate) struct Refusals {
    /// The VRF, the protocol and the next hop.
    warned: HashSet<(u32, Protocol, Option<NextHop>)>,
    /// When the interval began.
    since: Instant,
}

impl Default for Refusals {
    fn default() -> Self {
        Self {
            warned: HashSet::new(),
            since: Instant::now(),
        }
    }
}

impl Refusals {
    /// Whether to keep this route out of the RIB. The first one of a source in an
    /// interval is logged as a warning, any other for debugging only.
    pub(crate) fn refuse(&mut self, route: &Route) -> bool {
        self.refuse_at(route, Instant::now())
    }

    fn refuse_at(&mut self, route: &Route, now: Instant) -> bool {
        if !is_dynamic(route.protocol) {
            return false;
        }
        let Some(kind) = special_use(&route.prefix) else {
            return false;
        };
        let (prefix, protocol) = (route.prefix, route.protocol.name());
        let hop = route.nexthops.first();
        let source = (route.table, route.protocol, hop.cloned());
        if now.duration_since(self.since) >= WARN_INTERVAL {
            (self.warned, self.since) = (HashSet::new(), now);
        }
        if self.warned.len() < MAX_WARNED && self.warned.insert(source) {
            let via = hop.and_then(|h| h.gateway).map(|g| g.to_string());
            let interface = hop.and_then(|h| h.iface.as_deref());
            warn!(
                %prefix, protocol, via, interface, table = route.table,
                "refused a learned route to a {kind} destination; further ones from this source are not reported for an hour"
            );
        } else {
            debug!(%prefix, protocol, "refused a learned route to a {kind} destination");
        }
        true
    }
}

/// Whether routes of this protocol come from other routers.
fn is_dynamic(protocol: Protocol) -> bool {
    match protocol {
        Protocol::Connected | Protocol::Static | Protocol::Kernel => false,
        Protocol::Rip | Protocol::Ospf | Protocol::Isis | Protocol::Babel | Protocol::Bgp => true,
    }
}

/// What makes this prefix one that is never routed, if anything. A shorter prefix that
/// merely covers such addresses, like the default route, is an ordinary one.
pub(crate) fn special_use(prefix: &Prefix) -> Option<&'static str> {
    let addr = prefix.addr();
    let host = prefix.len() == prefix.max_len();
    let multicast_len = if addr.is_ipv4() { 4 } else { 8 };
    let mapped = match addr {
        IpAddr::V4(_) => false,
        IpAddr::V6(a) => a.to_ipv4_mapped().is_some() && prefix.len() >= 96,
    };
    let link_local = match addr {
        IpAddr::V4(_) => false,
        IpAddr::V6(a) => a.segments()[0] & 0xffc0 == 0xfe80 && prefix.len() >= 10,
    };
    if addr.is_loopback() {
        Some("loopback")
    } else if addr.is_multicast() && prefix.len() >= multicast_len {
        Some("multicast")
    } else if link_local {
        Some("link-local")
    } else if mapped {
        Some("IPv4-mapped")
    } else if host && addr.is_unspecified() {
        Some("unspecified")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(prefix: &str, protocol: Protocol, via: &str) -> Route {
        let hop = NextHop::via(via.parse().unwrap());
        Route::new(prefix.parse().unwrap(), protocol, vec![hop], 0)
    }

    #[test]
    fn knows_the_destinations_that_are_never_routed() {
        for (prefix, kind) in [
            ("127.0.0.0/8", "loopback"),
            ("127.0.0.1/32", "loopback"),
            ("::1/128", "loopback"),
            ("224.0.0.0/4", "multicast"),
            ("239.1.2.3/32", "multicast"),
            ("ff00::/8", "multicast"),
            ("ff02::5/128", "multicast"),
            ("fe80::/10", "link-local"),
            ("febf::1/128", "link-local"),
            ("0.0.0.0/32", "unspecified"),
            ("::/128", "unspecified"),
            ("::ffff:0:0/96", "IPv4-mapped"),
            ("::ffff:127.0.0.1/128", "IPv4-mapped"),
            ("::ffff:10.0.0.0/104", "IPv4-mapped"),
        ] {
            assert_eq!(
                special_use(&prefix.parse().unwrap()),
                Some(kind),
                "{prefix}"
            );
        }
        for prefix in [
            "0.0.0.0/0",
            "::/0",
            "0.0.0.0/1",
            "::/96",
            "126.0.0.0/7",
            "128.0.0.0/8",
            "169.254.0.0/16",
            "169.254.7.0/30",
            "169.254.169.254/32",
            "169.253.0.0/16",
            "223.255.255.0/24",
            "240.0.0.0/8",
            "224.0.0.0/3",
            "fe80::/9",
            "fe00::/7",
            "::/8",
            "::fffe:0:0/95",
            "::fffe:0:0/96",
            "fe00::/9",
            "fec0::/64",
            "fd00::/8",
        ] {
            assert_eq!(special_use(&prefix.parse().unwrap()), None, "{prefix}");
        }
    }

    #[test]
    fn refuses_what_was_learned_and_not_what_was_configured() {
        let mut refusals = Refusals::default();
        let lo = |protocol| route("127.0.0.1/32", protocol, "10.0.0.2");
        for protocol in [Protocol::Connected, Protocol::Static, Protocol::Kernel] {
            assert!(!refusals.refuse(&lo(protocol)));
        }
        for protocol in [
            Protocol::Rip,
            Protocol::Ospf,
            Protocol::Isis,
            Protocol::Babel,
            Protocol::Bgp,
        ] {
            assert!(refusals.refuse(&lo(protocol)));
            assert!(!refusals.refuse(&route("10.9.0.0/16", protocol, "10.0.0.2")));
        }
    }

    #[test]
    fn warns_once_per_source_and_not_without_end() {
        let mut refusals = Refusals::default();
        for prefix in ["127.0.0.1/32", "224.0.0.0/4", "127.0.0.1/32"] {
            assert!(refusals.refuse(&route(prefix, Protocol::Rip, "10.0.0.2")));
        }
        assert_eq!(refusals.warned.len(), 1);
        for n in 0..=255 {
            let via = format!("10.0.1.{n}");
            assert!(refusals.refuse(&route("127.0.0.1/32", Protocol::Rip, &via)));
        }
        assert_eq!(refusals.warned.len(), MAX_WARNED);
        // An hour later there is room for others again.
        let other = route("127.0.0.1/32", Protocol::Bgp, "10.0.2.1");
        let start = refusals.since;
        assert!(refusals.refuse_at(&other, start + WARN_INTERVAL - Duration::from_secs(1)));
        assert_eq!(refusals.warned.len(), MAX_WARNED);
        assert!(refusals.refuse_at(&other, start + WARN_INTERVAL));
        assert_eq!(refusals.warned.len(), 1);
    }
}

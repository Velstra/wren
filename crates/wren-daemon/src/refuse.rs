//! Destinations that a routing protocol may not bring into the RIB: loopback,
//! multicast and IPv6 link-local ones, and the unspecified address. None of them can be
//! routed to another router; a neighbour that announces one is misconfigured, or
//! wants our traffic. The router checks this in one place, for every protocol.
//! A static route is the operator's own business.
//!
//! `169.254.0.0/16` is link-local too (RFC 3927), but many tunnels are numbered from it,
//! and their networks are routed.

use std::collections::HashSet;
use std::net::IpAddr;

use tracing::{debug, warn};
use wren_core::{NextHop, Prefix, Protocol, Route};

/// How many sources get a warning of their own. The next hop comes from the network,
/// so without a limit a neighbour could fill the memory and the log.
const MAX_WARNED: usize = 64;

/// The routes refused so far, for one warning per source.
#[derive(Default)]
pub(crate) struct Refusals {
    /// The VRF, the protocol and the next hop.
    warned: HashSet<(u32, Protocol, Option<NextHop>)>,
}

impl Refusals {
    /// Whether to keep this route out of the RIB. The first one of a source is logged
    /// as a warning, any other for debugging only.
    pub(crate) fn refuse(&mut self, route: &Route) -> bool {
        if !is_dynamic(route.protocol) {
            return false;
        }
        let Some(kind) = special_use(&route.prefix) else {
            return false;
        };
        let (prefix, protocol) = (route.prefix, route.protocol.name());
        let hop = route.nexthops.first();
        let source = (route.table, route.protocol, hop.cloned());
        if self.warned.len() < MAX_WARNED && self.warned.insert(source) {
            let via = hop.and_then(|h| h.gateway).map(|g| g.to_string());
            let interface = hop.and_then(|h| h.iface.as_deref());
            warn!(
                %prefix, protocol, via, interface, table = route.table,
                "refused a learned route to a {kind} destination; further ones from this source are not reported"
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
fn special_use(prefix: &Prefix) -> Option<&'static str> {
    let addr = prefix.addr();
    let host = prefix.len() == prefix.max_len();
    let link_local = match addr {
        IpAddr::V4(_) => false,
        IpAddr::V6(a) => a.segments()[0] & 0xffc0 == 0xfe80 && prefix.len() >= 10,
    };
    if addr.is_loopback() {
        Some("loopback")
    } else if addr.is_multicast() {
        Some("multicast")
    } else if link_local {
        Some("link-local")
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
    }
}

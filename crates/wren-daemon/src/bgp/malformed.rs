//! What the log says about an UPDATE with an error (RFC 7606 §6).

use std::fmt::Write as _;
use std::net::IpAddr;

use tokio::time::Instant;
use tracing::warn;
use wren_bgp::message::Update;

use super::mp_unreach_unicast;
use crate::loglimit::LogLimit;

/// Seconds between two lines about one session.
const LOG_SECS: u64 = 60;
/// Routes named in a line; the message in it holds them all.
const LOG_ROUTES: usize = 10;

/// Reports the UPDATEs of one session that the decoder could not use in full. A peer can
/// send them at any rate, so only some are logged, with the number of the others.
pub(super) struct MalformedLog {
    peer: IpAddr,
    since: Instant,
    limit: LogLimit,
}

impl MalformedLog {
    pub(super) fn new(peer: IpAddr) -> Self {
        Self {
            peer,
            since: Instant::now(),
            limit: LogLimit::default(),
        }
    }

    /// `message` is `update` as it was received.
    pub(super) fn report(&mut self, update: &Update, message: &[u8]) {
        let Some(error) = &update.malformed else {
            return;
        };
        if !self.limit.allow(self.since.elapsed().as_secs(), LOG_SECS) {
            return;
        }
        warn!(
            peer = %self.peer,
            error = %error,
            withdrawn = %withdrawn(update),
            not_logged = self.limit.take_suppressed(),
            update = %hex(message),
            "malformed BGP UPDATE"
        );
    }
}

/// The unicast routes an UPDATE withdraws, the first of them by name.
fn withdrawn(update: &Update) -> String {
    let mp = mp_unreach_unicast(update).map(|(_, prefix)| prefix);
    let mut routes = update.withdrawn.iter().chain(mp);
    let named: Vec<String> = routes
        .by_ref()
        .take(LOG_ROUTES)
        .map(ToString::to_string)
        .collect();
    let named = named.join(" ");
    match routes.count() {
        0 => named,
        more => format!("{named} and {more} more"),
    }
}

/// A message as it was received, for the log.
pub(super) fn hex(message: &[u8]) -> String {
    message.iter().fold(String::new(), |mut out, octet| {
        let _ = write!(out, "{octet:02x}");
        out
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_first_routes_are_named() {
        let update = |count: u8| Update {
            withdrawn: (0..count)
                .map(|k| format!("10.{k}.0.0/16").parse().unwrap())
                .collect(),
            ..Default::default()
        };
        assert_eq!(withdrawn(&update(0)), "");
        assert_eq!(withdrawn(&update(2)), "10.0.0.0/16 10.1.0.0/16");
        assert!(withdrawn(&update(10)).ends_with(" 10.9.0.0/16"));
        assert!(withdrawn(&update(12)).ends_with(" 10.9.0.0/16 and 2 more"));
    }
}

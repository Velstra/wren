//! # Multipath routes the kernel takes only in part
//!
//! The kernel accepts a multipath route as a whole or not at all: one path whose link
//! is gone and it refuses the others with it. When it does, the router installs the
//! paths it can have ([`install_usable_paths`]) and leaves those in place that are
//! there already ([`installed_paths`]). The route still counts as refused, so every
//! further pass tries the full set first.

use std::collections::BTreeSet;

use wren_core::{FibChange, Route};
use wren_netlink::same_kernel_route;

use crate::fib::FibHandle;

/// Which of the paths of `want` `have` consists of, by position, if it is the same
/// route with fewer paths. `None` if it differs in anything else, or has them all.
pub fn installed_paths(want: &Route, have: &Route) -> Option<BTreeSet<usize>> {
    let without_paths = |route: &Route| Route {
        nexthops: Vec::new(),
        ..route.clone()
    };
    if have.nexthops.is_empty()
        || have.nexthops.len() >= want.nexthops.len()
        || !same_kernel_route(&without_paths(want), &without_paths(have))
    {
        return None;
    }
    let single = have.nexthops.len() == 1;
    have.nexthops
        .iter()
        .try_fold(BTreeSet::new(), |mut found, have| {
            let position = want.nexthops.iter().enumerate().position(|(i, want)| {
                !found.contains(&i)
                    && want.gateway == have.gateway
                    && (want.iface.is_none() || want.iface == have.iface)
                    // The kernel keeps no weight for a single path.
                    && (single || want.weight.clamp(1, 256) == have.weight)
            })?;
            found.insert(position);
            Some(found)
        })
}

/// Install as many paths of `route` as the kernel takes, after it refused all of them
/// together. `have` is what it holds for the prefix now. Returns how many are in use.
///
/// Paths already in use are offered first, together and then one by one, so that a
/// working one is never withdrawn for the sake of trying another.
pub async fn install_usable_paths(fib: &FibHandle, route: &Route, have: Option<&Route>) -> usize {
    let all = route.nexthops.len();
    if all < 2 {
        return 0;
    }
    let accepts = async |paths: &BTreeSet<usize>| {
        let nexthops = paths.iter().map(|i| route.nexthops[*i].clone()).collect();
        let part = Route {
            nexthops,
            ..route.clone()
        };
        fib.apply(FibChange::Install(part)).await.is_ok()
    };
    let in_use = have
        .and_then(|have| installed_paths(route, have))
        .unwrap_or_default();
    // One of those in use may no longer be possible; then start afresh.
    let mut usable = if !in_use.is_empty() && accepts(&in_use).await {
        in_use.clone()
    } else {
        BTreeSet::new()
    };
    for path in in_use.into_iter().chain(0..all) {
        let more: BTreeSet<_> = usable.iter().copied().chain([path]).collect();
        // All of them together is what the kernel has just refused.
        if more.len() > usable.len() && more.len() < all && accepts(&more).await {
            usable = more;
        }
    }
    usable.len()
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use wren_core::{Fib, FibError, NextHop, Protocol};

    fn hop(n: u8, iface: Option<&str>, weight: u16) -> NextHop {
        NextHop {
            gateway: Some([192, 0, 2, n].into()),
            iface: iface.map(Into::into),
            weight,
        }
    }

    fn route(nexthops: Vec<NextHop>) -> Route {
        Route::new("10.99.0.0/24".parse().unwrap(), Protocol::Bgp, nexthops, 10)
    }

    #[test]
    fn a_route_with_fewer_paths_is_recognised_as_part_of_the_wanted_one() {
        let want = route(vec![hop(1, None, 1), hop(2, None, 5), hop(3, None, 1)]);
        let part = |nexthops| installed_paths(&want, &route(nexthops));
        // The kernel names the interface, and drops the weight of a single path.
        assert_eq!(part(vec![hop(2, Some("v2"), 1)]), Some(BTreeSet::from([1])));
        assert_eq!(
            part(vec![hop(3, Some("v3"), 1), hop(1, Some("v1"), 1)]),
            Some(BTreeSet::from([0, 2]))
        );
        assert_eq!(part(want.nexthops.clone()), None, "that is all of it");
        assert_eq!(part(Vec::new()), None, "a blackhole is no part of it");
        assert_eq!(part(vec![hop(4, None, 1)]), None, "a foreign gateway");
        assert_eq!(
            part(vec![hop(1, None, 1), hop(2, None, 1)]),
            None,
            "another weight"
        );
        assert_eq!(
            part(vec![hop(1, None, 1), hop(1, None, 1)]),
            None,
            "one path twice"
        );
        let mut other = route(vec![hop(1, None, 1)]);
        other.metric = 11;
        assert_eq!(installed_paths(&want, &other), None, "another metric");

        let pinned = route(vec![hop(1, Some("v1"), 1), hop(2, Some("v2"), 1)]);
        let elsewhere = route(vec![hop(1, Some("v9"), 1)]);
        assert_eq!(installed_paths(&pinned, &elsewhere), None);
    }

    /// Refuses a route with a path over one of the `dead` gateways, and records the
    /// ones it takes.
    struct Picky {
        dead: Vec<u8>,
        taken: Arc<Mutex<Vec<Vec<NextHop>>>>,
    }

    impl Fib for Picky {
        fn apply(&mut self, change: &FibChange) -> Result<(), FibError> {
            let FibChange::Install(route) = change else {
                unreachable!("nothing is removed")
            };
            let dead = |hop: &NextHop| self.dead.iter().any(|n| *hop == self::hop(*n, None, 1));
            if route.nexthops.iter().any(dead) {
                return Err(FibError("no".into()));
            }
            self.taken.lock().unwrap().push(route.nexthops.clone());
            Ok(())
        }
    }

    #[tokio::test]
    async fn a_working_path_stays_in_use_while_the_others_are_tried() {
        let paths =
            |numbers: &[u8]| -> Vec<_> { numbers.iter().map(|n| hop(*n, None, 1)).collect() };
        // (dead, in use before, what is written)
        type Case = (&'static [u8], &'static [u8], &'static [&'static [u8]]);
        let cases: [Case; 5] = [
            (&[3], &[], &[&[1], &[1, 2]]),
            (&[3], &[1, 2], &[&[1, 2]]),
            // 3 was in use and died, 1 is possible again: 2 must stay throughout.
            (&[3], &[2, 3], &[&[2], &[1, 2]]),
            (&[1, 3], &[3], &[&[2]]),
            (&[1, 2, 3], &[1], &[]),
        ];
        for (dead, in_use, written) in cases {
            let taken = Arc::new(Mutex::new(Vec::new()));
            let fib = crate::fib::spawn(Box::new(Picky {
                dead: dead.to_vec(),
                taken: taken.clone(),
            }));
            let have = route(paths(in_use));
            let usable = install_usable_paths(&fib, &route(paths(&[1, 2, 3])), Some(&have)).await;
            let written: Vec<_> = written.iter().map(|numbers| paths(numbers)).collect();
            assert_eq!(usable, written.last().map_or(0, Vec::len));
            assert_eq!(*taken.lock().unwrap(), written);
        }
    }
}

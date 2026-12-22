//! The database exchange and flooding of the OSPFv2 and OSPFv3 runners.
//!
//! Both runners include this file as a child module, so every test runs once per
//! protocol: the names used here (`Ospf`, `Lsa`, `speaker`, …) resolve to the
//! including runner's own. [`SENT`] stands in for the socket.

use std::cell::RefCell;

use super::tests::*;
use super::*;

thread_local! {
    /// What the runner's `send` was given since it was last emptied.
    pub(super) static SENT: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}

/// Every LSA header a speaker holds, by database, without the age.
fn databases(speaker: &Ospf) -> Vec<(usize, LsaKey, i32, u16, u16)> {
    lsdbs(speaker)
        .into_iter()
        .enumerate()
        .flat_map(|(i, db)| db.iter().map(move |l| (i, l.header)))
        .map(|(i, h)| (i, h.key(), h.ls_seq, h.ls_checksum, h.length))
        .collect()
}

/// What the database holds is what the wire carries, also after an LSA was changed:
/// flushed, or originated again with a new sequence number.
#[tokio::test]
async fn stored_checksums_stay_right_when_an_lsa_changes() {
    let assert_stamped = |speaker: &Ospf, when: &str| {
        for lsa in lsdbs(speaker).into_iter().flat_map(|db| db.iter()) {
            let mut stamped = lsa.clone();
            stamped.stamp();
            assert_eq!(lsa.header, stamped.header, "{when}");
        }
    };
    let mut speaker = speaker(LOW, HIGH, 1500, 3).await;
    speaker
        .apply_redistribution(Redistribution::Announce(external_route()))
        .await;
    speaker.reoriginate_and_flood().await;
    assert_stamped(&speaker, "originated");
    assert!(databases(&speaker).len() > 4);

    let external = external_route().prefix;
    speaker
        .apply_redistribution(Redistribution::Withdraw(external))
        .await;
    // Flush an area LSA too: one we are no longer the originator of.
    let stale = router_lsa([5, 5, 5, 5], [5, 5, 5, 5], 1);
    let area = speaker.areas.get_mut(&BACKBONE).unwrap();
    area.originated_networks.insert(stale.key());
    area.lsdb.install(stale.clone());
    speaker.lsa_seqs.insert((BACKBONE, stale.key()), 2);
    speaker.reoriginate_and_flood().await;
    let flushed = lsdbs(&speaker)
        .into_iter()
        .flat_map(|db| db.iter())
        .filter(|l| l.header.ls_age == MAX_AGE)
        .count();
    assert_eq!(flushed, 2);
    assert_stamped(&speaker, "flushed");
}

use super::*;
use crate::mcid::{mcid, VidTable};
use wren_isis::mt::{MtCap, MtField};
use wren_isis::pdu::Lsp;
use wren_isis::spb::{ect_algorithm, SpbInstance, VlanIdTuple};
use wren_isis::{IsLevel, LspId, SystemId};

fn region(name: &str) -> Mcid {
    mcid(name, 0, &VidTable::spb([(4051, true)], &[])).unwrap()
}

fn t(vid: u16, ect: u8, spbm: bool, use_flag: bool) -> BvidTuple {
    BvidTuple {
        ect_algorithm: ect_algorithm(ect),
        base_vid: vid,
        use_flag,
        spbm,
        reserved: 0,
    }
}

fn hello(mcids: Option<(Mcid, Mcid)>, tuples: Vec<BvidTuple>) -> HelloSpb {
    HelloSpb { mcids, tuples }
}

// --- §28.2 c: MCID ----------------------------------------------------------

#[test]
fn any_of_the_four_mcid_pairs_matches() {
    let (a, b, c, d) = (region("a"), region("b"), region("c"), region("d"));
    assert!(mcid_matches((&a, &b), (&a, &c)), "MCID = MCID");
    assert!(mcid_matches((&a, &b), (&c, &a)), "MCID = their Aux");
    assert!(mcid_matches((&a, &b), (&b, &c)), "our Aux = their MCID");
    assert!(mcid_matches((&a, &b), (&c, &b)), "Aux = Aux");
    assert!(!mcid_matches((&a, &b), (&c, &d)));
    assert!(!mcid_matches((&a, &a), (&c, &c)));
}

#[test]
fn an_mcid_mismatch_or_a_missing_mcid_is_a_region_boundary() {
    let (a, b) = (region("a"), region("b"));
    let ours = [t(4051, 1, true, true)];
    let local = Local {
        mcid: &a,
        aux_mcid: &a,
        tuples: &ours,
        check_mcid: true,
    };
    assert_eq!(
        oper_state(&local, &hello(Some((a, a)), ours.to_vec()), None),
        Ok(())
    );
    let e = oper_state(&local, &hello(Some((b, b)), ours.to_vec()), None).unwrap_err();
    assert_eq!(e, OperDown::McidMismatch { ours: a, theirs: b });
    let text = e.to_string();
    assert!(
        text.starts_with("MCID mismatch (region boundary): ours 'a' rev 0"),
        "{text}"
    );
    assert_eq!(
        oper_state(&local, &hello(None, ours.to_vec()), None),
        Err(OperDown::NoMcid)
    );
    // No further test is made once the MCID fails (§28.2 c): a Base VID
    // mismatch on top still reports the MCID.
    let other = [t(4051, 2, true, true)];
    assert!(matches!(
        oper_state(&local, &hello(Some((b, b)), other.to_vec()), None),
        Err(OperDown::McidMismatch { .. })
    ));
}

#[test]
fn mcid_check_ignore_skips_only_the_mcid() {
    let a = region("a");
    let ours = [t(4051, 1, true, true)];
    let local = Local {
        mcid: &a,
        aux_mcid: &a,
        tuples: &ours,
        check_mcid: false,
    };
    let zero = Mcid {
        format_selector: 0,
        name: [0; 32],
        revision: 0,
        digest: [0; 16],
    };
    assert_eq!(
        oper_state(&local, &hello(Some((zero, zero)), ours.to_vec()), None),
        Ok(())
    );
    assert_eq!(
        oper_state(&local, &hello(None, ours.to_vec()), None),
        Ok(())
    );
    // The Base VID rule still applies.
    assert!(matches!(
        oper_state(
            &local,
            &hello(Some((zero, zero)), vec![t(4051, 2, true, true)]),
            None
        ),
        Err(OperDown::BaseVid { vid: 4051, .. })
    ));
}

// --- §28.2 d, §28.9: Base VIDs --------------------------------------------------

#[test]
fn base_vid_matrix() {
    let ok = |ours: &[BvidTuple], theirs: &[BvidTuple]| check_base_vids(ours, theirs).is_ok();
    // Identical, Use-Flags in any combination.
    for (u1, u2) in [(true, true), (true, false), (false, true), (false, false)] {
        assert!(
            ok(&[t(100, 1, false, u1)], &[t(100, 1, false, u2)]),
            "{u1} {u2}"
        );
    }
    // ECT differs: matched only with both Use-Flags clear.
    assert!(!ok(&[t(100, 1, false, true)], &[t(100, 2, false, true)]));
    assert!(!ok(&[t(100, 1, false, true)], &[t(100, 2, false, false)]));
    assert!(!ok(&[t(100, 1, false, false)], &[t(100, 2, false, true)]));
    assert!(ok(&[t(100, 1, false, false)], &[t(100, 2, false, false)]));
    // Mode differs: the same rule.
    assert!(!ok(&[t(100, 1, true, true)], &[t(100, 1, false, true)]));
    assert!(!ok(&[t(100, 1, true, false)], &[t(100, 1, false, true)]));
    assert!(ok(&[t(100, 1, true, false)], &[t(100, 1, false, false)]));
    // A VID listed by one end only: unmatched if its Use-Flag is set there.
    assert!(!ok(
        &[t(100, 1, false, true), t(200, 1, true, false)],
        &[t(200, 1, true, false)]
    ));
    assert!(!ok(
        &[t(200, 1, true, false)],
        &[t(200, 1, true, false), t(100, 1, false, true)]
    ));
    assert!(ok(
        &[t(100, 1, false, false), t(200, 1, true, false)],
        &[t(200, 1, true, false)]
    ));
    // Neither end lists anything.
    assert!(ok(&[], &[]));
    // The first unmatched VID, both sides quoted.
    let e = check_base_vids(
        &[t(100, 1, false, true), t(4051, 1, true, true)],
        &[t(100, 1, false, true), t(4051, 3, true, false)],
    )
    .unwrap_err();
    assert_eq!(
        e.to_string(),
        "Base VID 4051 differs with a Use-Flag set: ours 4051/01/m U, theirs 4051/03/m"
    );
    let e = check_base_vids(&[t(7, 1, true, true)], &[]).unwrap_err();
    assert!(e.to_string().ends_with("ours 7/01/m U, theirs none"), "{e}");
}

#[test]
fn a_vid_listed_twice_must_be_listed_alike() {
    let two = [t(100, 1, false, true), t(100, 2, false, true)];
    assert!(check_base_vids(&two, &two).is_ok());
    assert!(check_base_vids(&two, &two[..1]).is_err());
}

// --- §28.2 e, f: altered while in use ------------------------------------------

#[test]
fn altering_ect_or_mode_in_use_is_detected() {
    let ours = [t(100, 1, false, true), t(4051, 1, true, false)];
    let before = [t(100, 1, false, true), t(4051, 1, true, false)];
    // ECT of a VID in use.
    assert_eq!(
        altered_in_use(
            &ours,
            &before,
            &[t(100, 2, false, true), t(4051, 1, true, false)]
        ),
        Some(100)
    );
    // Mode of a VID in use.
    assert_eq!(
        altered_in_use(
            &ours,
            &before,
            &[t(100, 1, true, true), t(4051, 1, true, false)]
        ),
        Some(100)
    );
    // ECT of a VID with every Use-Flag clear: allowed (§28.9 migration).
    assert_eq!(
        altered_in_use(
            &ours,
            &before,
            &[t(100, 1, false, true), t(4051, 2, true, false)]
        ),
        None
    );
    // Our Use-Flag alone makes it "in use".
    let ours_use = [t(100, 1, false, true), t(4051, 1, true, true)];
    assert_eq!(
        altered_in_use(
            &ours_use,
            &before,
            &[t(100, 1, false, true), t(4051, 2, true, false)]
        ),
        Some(4051)
    );
    // The neighbour's Use-Flag in its previous Hello does too.
    let before_use = [t(100, 1, false, true), t(4051, 1, true, true)];
    assert_eq!(
        altered_in_use(
            &ours,
            &before_use,
            &[t(100, 1, false, true), t(4051, 2, true, false)]
        ),
        Some(4051)
    );
    // A Use-Flag that first appears in the same Hello as the change does
    // not: the VID was unused when it was moved (§28.9), and a service was
    // added on its new ECT at the same time.
    assert_eq!(
        altered_in_use(
            &ours,
            &before,
            &[t(100, 1, false, true), t(4051, 2, true, true)]
        ),
        None
    );
    // A Use-Flag change alone is not an alteration.
    assert_eq!(
        altered_in_use(
            &ours,
            &before,
            &[t(100, 1, false, false), t(4051, 1, true, true)]
        ),
        None
    );
    // A VID removed or added is not an alteration.
    assert_eq!(
        altered_in_use(&ours, &before, &[t(4051, 1, true, false)]),
        None
    );
    assert_eq!(
        altered_in_use(
            &ours,
            &before,
            &[before[0], before[1], t(300, 1, true, true)]
        ),
        None
    );
}

#[test]
fn a_latched_alteration_keeps_the_link_down_until_undone_or_unused() {
    let a = region("a");
    let ours = [t(100, 1, false, true)];
    let local = Local {
        mcid: &a,
        aux_mcid: &a,
        tuples: &ours,
        check_mcid: true,
    };
    // While latched the link is down whatever the Hello says.
    let nbr = hello(Some((a, a)), vec![t(100, 2, false, true)]);
    let e = oper_state(&local, &nbr, Some(100)).unwrap_err();
    assert_eq!(e, OperDown::AlteredInUse { vid: 100 });
    assert!(e.to_string().starts_with("Base VID 100 changed in use"));
    // Still altered, a Use-Flag still set: the latch holds.
    assert!(!latch_released(100, &ours, &nbr.tuples));
    assert!(!latch_released(
        100,
        &[t(100, 1, false, false)],
        &nbr.tuples
    ));
    // The neighbour changed back to our ECT and mode: released, even with
    // the Use-Flags still set.
    assert!(latch_released(100, &ours, &[t(100, 1, false, true)]));
    assert!(latch_released(100, &ours, &[t(100, 1, false, false)]));
    // Back to our ECT but the other mode is not ours.
    assert!(!latch_released(100, &ours, &[t(100, 1, true, true)]));
    // The neighbour dropped the VID while ours is in use: not undone.
    assert!(!latch_released(100, &ours, &[t(200, 1, false, true)]));
    // Every Use-Flag clear: released (§28.9 lets an unused VID move).
    assert!(latch_released(
        100,
        &[t(100, 1, false, false)],
        &[t(100, 2, false, false)]
    ));
    assert!(latch_released(100, &[], &[t(200, 1, true, true)]));
}

#[test]
fn a_local_reassignment_in_use_is_found() {
    let before = [
        t(100, 1, false, true),
        t(200, 1, false, false),
        t(4051, 1, true, true),
        t(4052, 1, true, true),
    ];
    let after = [
        t(100, 2, false, true),  // ECT changed in use
        t(200, 2, false, false), // ECT changed, unused: §28.9 allows it
        t(4051, 1, false, true), // mode changed in use
        // 4052 removed: not an alteration
        t(300, 1, true, true), // added: not an alteration
    ];
    assert_eq!(reassigned_in_use(&before, &after), vec![100, 4051]);
    assert!(reassigned_in_use(&before, &before).is_empty());
}

// --- §28.12.4 e: the Use-Flag is the region's OR of U bits ----------------------

fn inst_lsp(sys: u8, frag: u8, mt: u16, lifetime: u16, trees: Vec<(u16, u8, bool)>) -> Lsp {
    let inst = SpbInstance {
        cist_root_id: [0; 8],
        cist_external_root_path_cost: 0,
        bridge_priority: 0x8000,
        reserved: 0,
        auto_sp_source_id: false,
        sp_source_id: u32::from(sys),
        trees: trees
            .into_iter()
            .map(|(vid, ect, u)| VlanIdTuple {
                use_flag: u,
                spbm: true,
                auto_spvid: false,
                reserved: 0,
                ect_algorithm: ect_algorithm(ect),
                base_vid: vid,
                spvid: 0,
            })
            .collect(),
    };
    Lsp {
        level: IsLevel::L1,
        remaining_lifetime: lifetime,
        lsp_id: LspId::new(SystemId([2, 0, 0, 0, 0, sys]), 0, frag),
        sequence_number: 1,
        checksum: 0,
        partition: false,
        attached: 0,
        overload: false,
        is_type: IsLevel::L1,
        tlvs: vec![Tlv::MtCapability(MtCap {
            mt: MtField::new(mt),
            sub_tlvs: vec![MtCapSubTlv::SpbInstance(inst)],
        })],
    }
}

#[test]
fn the_use_flags_are_the_or_of_every_live_bridge_u_bit() {
    let mut db = Lsdb::new();
    db.install(inst_lsp(
        1,
        0,
        0,
        1200,
        vec![(4051, 1, false), (4052, 2, false)],
    ));
    db.install(inst_lsp(
        2,
        0,
        0,
        1200,
        vec![(4051, 1, true), (4052, 2, false)],
    ));
    // The same VID under another ECT-ALGORITHM is another pair.
    db.install(inst_lsp(3, 0, 0, 1200, vec![(4052, 3, true)]));
    // Not counted: a purged LSP, another MT, a non-zero fragment.
    db.install(inst_lsp(4, 0, 0, 0, vec![(4052, 2, true)]));
    db.install(inst_lsp(5, 0, 9, 1200, vec![(4052, 2, true)]));
    db.install(inst_lsp(6, 1, 0, 1200, vec![(4052, 2, true)]));
    let flags = region_use_flags(&db, 0);
    assert_eq!(
        flags,
        BTreeSet::from([(4051, ect_algorithm(1)), (4052, ect_algorithm(3))])
    );
    assert_eq!(
        region_use_flags(&db, 9),
        BTreeSet::from([(4052, ect_algorithm(2))])
    );
    assert!(region_use_flags(&Lsdb::new(), 0).is_empty());
}

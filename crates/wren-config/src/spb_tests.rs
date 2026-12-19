use super::*;
use crate::Config;

/// A valid SPBM + SPBV configuration the error tests below break one field of.
const BASE: &str = r#"
[spb]
enabled = true
system-id = "0200.5e00.0001"

[[spb.interface]]
name = "eth1"

[[spb.interface]]
name = "eth2"
metric = 20
port-id = 0x9002

[[spb.bvid]]
vid = 4051
mode = "spbm"

[[spb.bvid]]
vid = 4052
mode = "spbm"
ect = 2

[[spb.bvid]]
vid = 100
mode = "spbv"
ect = 1
spvid = 101

[[spb.service]]
isid = 10000
bvid = 4051

[[spb.service]]
isid = 10001
bvid = 4052
transmit = false

[[spb.spbv-mac]]
vid = 100
mac = "01:00:5e:00:00:01"
receive = false
"#;

fn resolve(text: &str) -> Result<SpbSettings, ConfigError> {
    let cfg = Config::from_toml(text)?;
    Ok(cfg.spb_settings()?.expect("spb enabled"))
}

fn err(text: &str) -> String {
    match Config::from_toml(text) {
        Ok(_) => panic!("config was accepted:\n{text}"),
        Err(e) => e.to_string(),
    }
}

/// `BASE` with the first occurrence of `from` replaced by `to`.
fn base_with(from: &str, to: &str) -> String {
    assert!(BASE.contains(from), "{from:?} not in BASE");
    BASE.replacen(from, to, 1)
}

#[test]
fn resolves_defaults_and_parses_every_field() {
    let s = resolve(BASE).expect("valid");
    assert_eq!(s.system_id, [0x02, 0x00, 0x5e, 0x00, 0x00, 0x01]);
    assert_eq!(s.bridge_priority, 0x8000);
    // The low 20 bits of the System ID.
    assert_eq!(s.sp_source_id, 0x0_0001);
    assert_eq!(s.mt_id, 0);
    assert_eq!(s.area, vec![0x00]);
    assert_eq!((s.hello_interval, s.hello_multiplier), (10, 3));
    assert_eq!(
        s.interfaces,
        vec![
            SpbPortSettings {
                name: "eth1".into(),
                metric: 10,
                port_id: 0x8001,
            },
            SpbPortSettings {
                name: "eth2".into(),
                metric: 20,
                port_id: 0x9002,
            },
        ]
    );
    // Sorted by VID.
    let vids: Vec<_> = s
        .bvids
        .iter()
        .map(|b| (b.vid, b.mode, b.ect, b.spvid))
        .collect();
    assert_eq!(
        vids,
        vec![
            (100, SpbMode::Spbv, 1, Some(101)),
            (4051, SpbMode::Spbm, 1, None),
            (4052, SpbMode::Spbm, 2, None),
        ]
    );
    assert_eq!(
        s.services[1],
        SpbServiceSettings {
            isid: 10001,
            bvid: 4052,
            transmit: false,
            receive: true,
        }
    );
    assert_eq!(s.spbv_macs[0].mac, [0x01, 0x00, 0x5e, 0, 0, 1]);
    assert!(s.spbv_macs[0].transmit && !s.spbv_macs[0].receive);
}

#[test]
fn absent_or_disabled_spb_resolves_to_nothing() {
    let cfg = Config::from_toml("router-id = \"10.0.0.1\"\n").unwrap();
    assert!(cfg.spb.is_none());
    assert_eq!(cfg.spb_settings().unwrap(), None);
    // A disabled section is not validated at all.
    let cfg = Config::from_toml("[spb]\nenabled = false\nsystem-id = \"nonsense\"\n").unwrap();
    assert_eq!(cfg.spb_settings().unwrap(), None);
}

#[test]
fn unknown_keys_are_refused() {
    assert!(err(&base_with("enabled = true", "enabled = true\nbogus = 1")).contains("bogus"));
    assert!(err(&base_with("name = \"eth1\"", "name = \"eth1\"\nmtu = 1500")).contains("mtu"));
}

#[test]
fn system_id_must_be_a_unicast_nonzero_mac() {
    let missing = BASE.replacen("system-id = \"0200.5e00.0001\"\n", "", 1);
    assert!(err(&missing).contains("system-id is required"));
    assert!(err(&base_with("0200.5e00.0001", "0200.5e00")).contains("12 hex digits"));
    assert!(err(&base_with("0200.5e00.0001", "0000.0000.0000")).contains("zero"));
    assert!(err(&base_with("0200.5e00.0001", "0300.5e00.0001")).contains("group MAC"));
    // Colon form is accepted too.
    let s = resolve(&base_with("0200.5e00.0001", "02:00:5e:00:00:02")).unwrap();
    assert_eq!(s.system_id[5], 2);
}

#[test]
fn sp_source_id_must_be_nonzero_and_20_bits() {
    let with = |v: &str| {
        base_with(
            "enabled = true",
            &format!("enabled = true\nsp-source-id = {v}"),
        )
    };
    assert!(err(&with("0")).contains("not yet allocated"));
    assert!(err(&with("0x100000")).contains("20 bits"));
    assert_eq!(resolve(&with("0xfffff")).unwrap().sp_source_id, 0xfffff);
    // A System ID whose low 20 bits are zero needs an explicit SPSourceID once
    // there is an SPBM B-VID.
    assert!(err(&base_with("0200.5e00.0001", "0200.5e00.0000")).contains("sp-source-id"));
}

#[test]
fn vids_must_be_usable_and_distinct() {
    assert!(err(&base_with("vid = 4051", "vid = 0")).contains("not a usable VID"));
    assert!(err(&base_with("vid = 4051", "vid = 4095")).contains("not a usable VID"));
    assert!(err(&base_with("vid = 4052", "vid = 4051")).contains("VID 4051 is used twice"));
    // An SPVID may collide with neither a Base VID nor another SPVID.
    assert!(err(&base_with("spvid = 101", "spvid = 4051")).contains("used twice"));
    assert!(err(&base_with("spvid = 101", "spvid = 100")).contains("used twice"));
}

#[test]
fn spvid_rules() {
    assert!(err(&base_with("spvid = 101", "spvid = 0")).contains("spvid 0"));
    assert!(err(&base_with("spvid = 101", "spvid = 4095")).contains("spvid 4095"));
    let none = base_with("spvid = 101\n", "");
    assert!(err(&none).contains("needs an spvid"));
    let on_spbm = base_with("mode = \"spbm\"\n", "mode = \"spbm\"\nspvid = 300\n");
    assert!(err(&on_spbm).contains("only for mode = \"spbv\""));
}

#[test]
fn ect_must_be_a_shortest_path_algorithm() {
    assert!(err(&base_with("ect = 2", "ect = 0")).contains("ect 0 is out of range"));
    assert!(err(&base_with("ect = 2", "ect = 17")).contains("ect 17 is out of range"));
    assert_eq!(
        resolve(&base_with("ect = 2", "ect = 16")).unwrap().bvids[2].ect,
        16
    );
    assert!(err(&base_with("mode = \"spbm\"", "mode = \"pbb\"")).contains("pbb"));
}

#[test]
fn at_most_29_bvids() {
    let mut text = BASE.to_string();
    // BASE has three; add 27 more → 30.
    for vid in 1000..1027 {
        text.push_str(&format!("\n[[spb.bvid]]\nvid = {vid}\nmode = \"spbm\"\n"));
    }
    assert!(err(&text).contains("at most 29"));
    // 29 is fine.
    let mut text = BASE.to_string();
    for vid in 1000..1026 {
        text.push_str(&format!("\n[[spb.bvid]]\nvid = {vid}\nmode = \"spbm\"\n"));
    }
    assert_eq!(resolve(&text).unwrap().bvids.len(), 29);
}

#[test]
fn isid_rules() {
    assert!(err(&base_with("isid = 10000", "isid = 0")).contains("out of range"));
    assert!(err(&base_with("isid = 10000", "isid = 16777216")).contains("out of range"));
    // The control I-SID of erratum 3503, in either spelling.
    assert!(err(&base_with("isid = 10000", "isid = 255")).contains("reserved"));
    assert!(err(&base_with("isid = 10000", "isid = 0x0000ff")).contains("erratum 3503"));
    assert!(resolve(&base_with("isid = 10000", "isid = 0xfff")).is_ok());
    // On an unknown B-VID, on an SPBV Base VID, and twice on one B-VID.
    assert!(err(&base_with("bvid = 4051", "bvid = 7")).contains("not a configured"));
    assert!(err(&base_with("bvid = 4051", "bvid = 100")).contains("SPBV Base VID"));
    assert!(err(&base_with(
        "isid = 10001\nbvid = 4052",
        "isid = 10000\nbvid = 4051"
    ))
    .contains("listed twice"));
    // The same I-SID on two B-VIDs is two memberships, allowed.
    assert!(resolve(&base_with("isid = 10001", "isid = 10000")).is_ok());
}

#[test]
fn spbv_mac_rules() {
    assert!(err(&base_with("01:00:5e:00:00:01", "01:00:5e")).contains("must be a MAC"));
    assert!(err(&base_with("vid = 100\nmac", "vid = 4051\nmac")).contains("SPBM B-VID"));
    assert!(err(&base_with("vid = 100\nmac", "vid = 7\nmac")).contains("not a configured"));
    let twice = format!("{BASE}\n[[spb.spbv-mac]]\nvid = 100\nmac = \"01-00-5e-00-00-01\"\n");
    assert!(err(&twice).contains("listed twice"));
}

#[test]
fn interface_rules() {
    let none = BASE.replacen("[[spb.interface]]\nname = \"eth1\"\n", "", 1);
    let none = none.replacen(
        "[[spb.interface]]\nname = \"eth2\"\nmetric = 20\nport-id = 0x9002\n",
        "",
        1,
    );
    assert!(err(&none).contains("at least one [[spb.interface]]"));
    assert!(err(&base_with("name = \"eth2\"", "name = \"eth1\"")).contains("listed twice"));
    assert!(err(&base_with("metric = 20", "metric = 0")).contains("out of range"));
    assert!(err(&base_with("metric = 20", "metric = 16777215")).contains("do not use"));
    assert!(err(&base_with("port-id = 0x9002", "port-id = 0x9000")).contains("port number 0"));
    // eth1 defaults to 0x8001; 0x9001 has the same port number.
    assert!(err(&base_with("port-id = 0x9002", "port-id = 0x9001")).contains("share port number 1"));
}

#[test]
fn hello_timer_rules() {
    let with = |k: &str| base_with("enabled = true", &format!("enabled = true\n{k}"));
    assert!(err(&with("hello-interval = 0")).contains("at least 1"));
    assert!(err(&with("hello-multiplier = 1")).contains("2..=100"));
    assert!(err(&with("hello-interval = 30000")).contains("16-bit Holding Time"));
    assert_eq!(
        resolve(&with("hello-interval = 1")).unwrap().hello_interval,
        1
    );
}

#[test]
fn mt_id_and_area() {
    let with = |k: &str| base_with("enabled = true", &format!("enabled = true\n{k}"));
    assert!(err(&with("mt-id = 4096")).contains("mt-id 4096"));
    assert_eq!(resolve(&with("mt-id = 4094")).unwrap().mt_id, 4094);
    assert!(err(&with("area = \"4\"")).contains("area"));
    assert!(err(&with("area = \"zz\"")).contains("area"));
    assert_eq!(
        resolve(&with("area = \"49.0001\"")).unwrap().area,
        vec![0x49, 0x00, 0x01]
    );
}

#[test]
fn an_nni_port_cannot_also_run_ip_isis() {
    let text = format!("{BASE}\n[isis]\nenabled = true\ninterfaces = [\"eth0\", \"eth2\"]\n");
    assert!(err(&text).contains("also an [isis] interface"));
    // A disabled [isis] does not claim the port.
    let text = format!("{BASE}\n[isis]\nenabled = false\ninterfaces = [\"eth2\"]\n");
    assert!(resolve(&text).is_ok());
}

#[test]
fn parse_mac_accepts_the_three_spellings() {
    let want = Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
    assert_eq!(parse_mac("aa:bb:cc:dd:ee:ff"), want);
    assert_eq!(parse_mac("AA-BB-CC-DD-EE-FF"), want);
    assert_eq!(parse_mac("aabb.ccdd.eeff"), want);
    assert_eq!(parse_mac("aabb.ccdd.eef"), None);
    assert_eq!(parse_mac("gabb.ccdd.eeff"), None);
}

/// `BASE` with `extra` added to the `[spb]` table.
fn spb_with(extra: &str) -> String {
    base_with("enabled = true", &format!("enabled = true\n{extra}"))
}

#[test]
fn bridge_priority_keeps_the_system_id_extension_free() {
    assert!(err(&spb_with("bridge-priority = 0x8001")).contains("multiple of 4096"));
    assert!(err(&spb_with("bridge-priority = 4097")).contains("multiple of 4096"));
    assert_eq!(
        resolve(&spb_with("bridge-priority = 0x1000"))
            .unwrap()
            .bridge_priority,
        0x1000
    );
    assert_eq!(
        resolve(&spb_with("bridge-priority = 0"))
            .unwrap()
            .bridge_priority,
        0
    );
}

#[test]
fn reserved_mt_ids_are_refused() {
    for mt in [1, 2, 3, 4, 4095] {
        assert!(
            err(&spb_with(&format!("mt-id = {mt}"))).contains("reserved"),
            "{mt}"
        );
    }
    assert_eq!(resolve(&spb_with("mt-id = 5")).unwrap().mt_id, 5);
    assert_eq!(resolve(&spb_with("mt-id = 4094")).unwrap().mt_id, 4094);
}

#[test]
fn spbv_mac_may_not_be_zero_or_broadcast() {
    for bad in ["00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"] {
        let text = base_with("mac = \"01:00:5e:00:00:01\"", &format!("mac = \"{bad}\""));
        assert!(err(&text).contains("broadcast"), "{bad}");
    }
}

#[test]
fn interface_names_fit_the_linux_limit() {
    let long = base_with("name = \"eth1\"", "name = \"abcdefghijklmnop\"");
    assert!(err(&long).contains("longer than 15"));
    let fits = base_with("name = \"eth1\"", "name = \"abcdefghijklmno\"");
    assert_eq!(resolve(&fits).unwrap().interfaces[0].name.len(), 15);
}

#[test]
fn max_lsps_defaults_and_is_bounded() {
    assert_eq!(resolve(BASE).unwrap().max_lsps, SPB_DEFAULT_MAX_LSPS);
    assert_eq!(resolve(&spb_with("max-lsps = 64")).unwrap().max_lsps, 64);
    assert!(err(&spb_with("max-lsps = 63")).contains("max-lsps 63 is out of range"));
    assert!(err(&spb_with("max-lsps = 65536")).contains("out of range"));
}

#[test]
fn authentication_resolves_like_isis() {
    assert_eq!(resolve(BASE).unwrap().auth, None);
    assert_eq!(
        resolve(&spb_with("auth-type = \"none\"")).unwrap().auth,
        None
    );
    assert_eq!(
        resolve(&spb_with("auth-type = \"text\"\nauth-key = \"pw\""))
            .unwrap()
            .auth,
        Some(SpbAuth::Text(b"pw".to_vec()))
    );
    assert_eq!(
        resolve(&spb_with("auth-type = \"hmac-md5\"\nauth-key = \"k\""))
            .unwrap()
            .auth,
        Some(SpbAuth::HmacMd5(b"k".to_vec()))
    );
    assert_eq!(
        resolve(&spb_with(
            "auth-type = \"hmac-sha256\"\nauth-key = \"k\"\nauth-key-id = 7"
        ))
        .unwrap()
        .auth,
        Some(SpbAuth::HmacSha256 {
            key: b"k".to_vec(),
            key_id: 7
        })
    );
    assert!(err(&spb_with("auth-type = \"hmac-sha256\"")).contains("requires a non-empty auth-key"));
    assert!(err(&spb_with("auth-type = \"hmac-sha256\"\nauth-key = \"\"")).contains("non-empty"));
    assert!(err(&spb_with("auth-type = \"md4\"\nauth-key = \"k\"")).contains("unknown auth-type"));
    assert!(err(&spb_with("auth-key = \"k\"")).contains("auth-type is not"));
    // The key never shows in the settings' Debug output.
    let s = resolve(&spb_with(
        "auth-type = \"hmac-sha256\"\nauth-key = \"s3cret\"",
    ))
    .unwrap();
    assert!(!format!("{s:?}").contains("s3cret"));
}

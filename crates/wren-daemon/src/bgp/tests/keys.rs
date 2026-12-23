//! Who may connect: the TCP-MD5 and TCP-AO keys, as the kernel takes them, and the peers
//! that are configured.

use super::*;
use std::os::fd::AsRawFd;
use tokio::io::AsyncReadExt;
use tokio::net::TcpSocket;

const PEER: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

fn ao(key: &str) -> TcpAuth {
    TcpAuth::Ao {
        key: key.into(),
        key_id: 100,
    }
}

/// Whether the kernel has TCP-AO.
fn has_tcp_ao() -> bool {
    let socket = TcpSocket::new_v4().unwrap();
    match ao("key").install(socket.as_raw_fd(), PEER) {
        Ok(()) => true,
        Err(e) => {
            eprintln!("skipped, no TCP-AO in this kernel: {e}");
            false
        }
    }
}

/// Whether [`PEER`] with the key `theirs` can connect to `socket`, which has the key
/// `ours` for it.
async fn connects(socket: TcpSocket, ours: &TcpAuth, theirs: &TcpAuth) -> bool {
    ours.install(socket.as_raw_fd(), PEER).unwrap();
    connects_to(&socket.listen(1).unwrap(), theirs).await
}

/// Whether [`PEER`] with the key `theirs` can connect to `listener`.
async fn connects_to(listener: &TcpListener, theirs: &TcpAuth) -> bool {
    let port = listener.local_addr().unwrap().port();
    let client = TcpSocket::new_v4().unwrap();
    theirs.install(client.as_raw_fd(), PEER).unwrap();
    let connected = timeout(
        Duration::from_millis(300),
        client.connect((PEER, port).into()),
    );
    matches!(connected.await, Ok(Ok(_)))
}

fn ipv4_socket() -> TcpSocket {
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind((Ipv4Addr::UNSPECIFIED, 0).into()).unwrap();
    socket
}

/// The kind of socket wren listens on when one of its peers has an IPv6 address.
fn dual_stack_socket() -> TcpSocket {
    let socket = TcpSocket::new_v6().unwrap();
    setsockopt_i32(socket.as_raw_fd(), libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 0).unwrap();
    socket.bind((Ipv6Addr::UNSPECIFIED, 0).into()).unwrap();
    socket
}

#[tokio::test]
async fn an_ipv4_peer_has_its_key_on_a_dual_stack_listener() {
    let md5 = |password: &str| TcpAuth::Md5(password.into());
    assert!(connects(dual_stack_socket(), &md5("one"), &md5("one")).await);
    assert!(!connects(dual_stack_socket(), &md5("one"), &md5("two")).await);
    assert!(!connects(dual_stack_socket(), &md5("one"), &TcpAuth::None).await);
    if has_tcp_ao() {
        assert!(connects(dual_stack_socket(), &ao("one"), &ao("one")).await);
        assert!(!connects(dual_stack_socket(), &ao("one"), &ao("two")).await);
        assert!(!connects(dual_stack_socket(), &ao("one"), &TcpAuth::None).await);
    }
}

#[tokio::test]
async fn the_whole_tcp_ao_key_counts() {
    if !has_tcp_ao() {
        return;
    }
    assert!(connects(ipv4_socket(), &ao("a long secret"), &ao("a long secret")).await);
    // The last bytes, and a key of a few bytes only.
    assert!(!connects(ipv4_socket(), &ao("a long secret"), &ao("a long secreT")).await);
    assert!(!connects(ipv4_socket(), &ao("one"), &ao("two")).await);
    // The longest key.
    let longest = "k".repeat(TCP_AO_MAXKEYLEN);
    assert!(connects(ipv4_socket(), &ao(&longest), &ao(&longest)).await);
}

#[tokio::test]
async fn a_listener_takes_and_loses_keys_while_it_listens() {
    let md5 = TcpAuth::Md5("one".into());
    let schemes = if has_tcp_ao() {
        vec![md5, ao("one")]
    } else {
        vec![md5]
    };
    for auth in schemes {
        let listener = dual_stack_socket().listen(8).unwrap();
        let fd = listener.as_raw_fd();
        assert!(connects_to(&listener, &TcpAuth::None).await);
        auth.install_on_listener(fd, PEER).unwrap();
        assert!(connects_to(&listener, &auth).await);
        assert!(!connects_to(&listener, &TcpAuth::None).await);
        auth.remove(fd, PEER).unwrap();
        assert!(!connects_to(&listener, &auth).await);
        assert!(connects_to(&listener, &TcpAuth::None).await);
    }
}

/// [`PEER`] as a neighbour with these `options`.
fn configured_peer(options: &str) -> BgpPeerCfg {
    let text = format!(
        "router-id = \"10.0.0.1\"\n[bgp]\nenabled = true\nlocal-as = 65001\n\
         [[bgp.neighbor]]\naddress = \"{PEER}\"\nremote-as = 65002\n{options}"
    );
    let cfg = wren_config::Config::from_toml(&text).unwrap();
    let bgp = crate::build_bgp_config(&cfg, cfg.bgp.as_ref().unwrap(), &Default::default());
    bgp.unwrap().peers.remove(0)
}

fn with_password(password: &str) -> BgpPeerCfg {
    BgpPeerCfg {
        password: Some(password.into()),
        ..configured_peer("")
    }
}

/// Whether the accept loop runs a session for [`PEER`] when it connects to `listener`.
async fn is_let_in(listener: &Listener, peer: &BgpPeerCfg, inbound: bool) -> bool {
    let peers = HashMap::from([(PEER, peer_props(peer, 65001, &[], inbound))]);
    let local = local_with_peers(&test_local(), peers, HashMap::new());
    let (_configured, view) = tokio::sync::watch::channel(Arc::new(local));
    let (tx, _rx) = mpsc::channel(16);
    let accepting = tokio::spawn(accept_loop(listener.socket.clone(), view, tx));
    let port = listener.socket.local_addr().unwrap().port();
    let mut client = TcpStream::connect((PEER, port)).await.unwrap();
    // A session begins with its OPEN, a refused connection is closed.
    let read = timeout(Duration::from_secs(5), client.read_u8()).await;
    accepting.abort();
    read.expect("an answer").is_ok()
}

#[tokio::test]
async fn a_peer_whose_key_the_listener_does_not_take_is_refused() {
    let mut listener = Listener::new(ipv4_socket().listen(8).unwrap(), &[]);
    let open = configured_peer("");
    assert!(listener.add(&open));
    assert!(is_let_in(&listener, &open, true).await);
    // The kernel has no room for such a key.
    let too_long = with_password(&"k".repeat(81));
    assert!(!listener.add(&too_long));
    assert!(!is_let_in(&listener, &too_long, false).await);
    // Neither does it open the door when it replaces a key.
    assert!(listener.add(&with_password("one")));
    assert!(!listener.add(&too_long));
}

#[tokio::test]
async fn a_new_key_replaces_the_one_before() {
    let mut listener = Listener::new(ipv4_socket().listen(8).unwrap(), &[]);
    let md5 = |password: &str| TcpAuth::Md5(password.into());
    assert!(listener.add(&with_password("one")));
    listener.remove(PEER);
    assert!(listener.add(&with_password("two")));
    assert!(connects_to(&listener.socket, &md5("two")).await);
    assert!(!connects_to(&listener.socket, &md5("one")).await);
    listener.remove(PEER);
    assert!(listener.add(&configured_peer("")));
    assert!(connects_to(&listener.socket, &TcpAuth::None).await);
}

#[tokio::test]
async fn a_connection_older_than_the_key_is_closed() {
    let mut listener = Listener::new(ipv4_socket().listen(8).unwrap(), &[]);
    let port = listener.socket.local_addr().unwrap().port();
    let mut early = TcpStream::connect((PEER, port)).await.unwrap();
    assert!(listener.add(&with_password("one")));
    let read = timeout(Duration::from_secs(5), early.read_u8()).await;
    assert!(read.expect("closed").is_err());
}

#[tokio::test]
async fn a_peer_is_refused_if_older_connections_could_not_be_closed() {
    let mut listener = Listener::new(ipv4_socket().listen(8).unwrap(), &[]);
    // SAFETY: the socket is open. It no longer listens after this, so accept fails.
    assert_eq!(unsafe { libc::shutdown(listener.fd(), libc::SHUT_RD) }, 0);
    assert!(!listener.add(&with_password("one")));
}

#[test]
fn a_session_follows_one_configuration_of_its_peer() {
    let peer = configured_peer("");
    let configure = || {
        let peers = HashMap::from([(PEER, peer_props(&peer, 65001, &[], true))]);
        local_with_peers(&test_local(), peers, HashMap::new())
    };
    let (first, second) = (configure(), configure());
    let id = |local: &Local| local.peers[&PEER].config_id;
    assert!(is_configured(&first, PEER, id(&first)));
    // Removed and configured again while the session was being opened.
    assert!(!is_configured(&second, PEER, id(&first)));
    assert!(is_configured(&second, PEER, id(&second)));
    assert!(!is_configured(&test_local(), PEER, id(&first)), "removed");
}

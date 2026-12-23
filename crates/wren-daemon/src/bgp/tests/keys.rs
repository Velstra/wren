//! The TCP-MD5 and TCP-AO keys, as the kernel takes them.

use super::*;
use std::os::fd::AsRawFd;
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
    let listener = socket.listen(1).unwrap();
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

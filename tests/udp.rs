use netprobe::udp;

use std::time::Duration;

use tokio::net::UdpSocket;

#[tokio::test]
async fn ping_against_echo_server() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap().to_string();
    tokio::spawn(udp::serve_echo(socket));

    let stats = udp::ping(
        &addr,
        3,
        Duration::from_secs(1),
        Duration::from_millis(10),
        |_, _| {},
    )
    .await
    .unwrap();

    assert_eq!((stats.sent, stats.received), (3, 3));
    assert_eq!(stats.loss_percent(), 0.0);
}

#[tokio::test]
async fn silent_peer_counts_as_loss() {
    // Bound but never reads or replies, so every probe must time out.
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = silent.local_addr().unwrap().to_string();
    let stats = udp::ping(
        &addr,
        2,
        Duration::from_millis(100),
        Duration::from_millis(10),
        |_, _| {},
    )
    .await
    .unwrap();

    assert_eq!((stats.sent, stats.received), (2, 0));
    drop(silent);
}

#[tokio::test]
async fn stale_replies_are_ignored() {
    // This peer answers every probe with a wrong sequence number first then the right one.
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = peer.local_addr().unwrap();

    tokio::spawn(async move {
        let mut buf = [0u8; 64];

        loop {
            let (len, from) = peer.recv_from(&mut buf).await.unwrap();
            let seq = udp::decode_probe(&buf[..len]).unwrap();
            peer.send_to(&udp::encode_probe(seq + 1000), from)
                .await
                .unwrap();
            peer.send_to(&buf[..len], from).await.unwrap();
        }
    });

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.connect(addr).await.unwrap();
    let rtt = udp::ping_once(&client, 7, Duration::from_secs(1)).await;

    assert!(rtt.is_ok());
}

#[tokio::test]
async fn echo_server_returns_arbitrary_datagrams_unchanged() {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(udp::serve_echo(server));

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.send_to(b"\x00\x01binary\xff", addr).await.unwrap();
    let mut buf = [0u8; 64];
    let (len, from) = client.recv_from(&mut buf).await.unwrap();

    assert_eq!(&buf[..len], b"\x00\x01binary\xff");
    assert_eq!(from, addr);
}

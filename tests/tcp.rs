use netprobe::certs::{SelfSigned, generate_self_signed};
use netprobe::{https, tcp};

use rustls::pki_types::ServerName;

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;

/// Start a server on a free port. Return its address and its cert so clients can trust it.
async fn spawn_echo() -> (String, SelfSigned) {
    let cert = generate_self_signed(&["localhost".to_string()]).unwrap();
    let tls = https::server_config(vec![cert.cert_der.clone()], cert.key_der.clone_key()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();

    tokio::spawn(tcp::serve_echo(listener, tls));
    (addr, cert)
}

/// Open a verified TLS connection to the echo server as a client.
async fn connect(addr: &str, cert: &SelfSigned) -> tokio_rustls::client::TlsStream<TcpStream> {
    let config = https::client_config(std::slice::from_ref(&cert.cert_der)).unwrap();
    let server_name = ServerName::try_from("localhost").unwrap();
    let tcp_stream = TcpStream::connect(addr).await.unwrap();

    TlsConnector::from(config)
        .connect(server_name, tcp_stream)
        .await
        .unwrap()
}

#[tokio::test]
async fn echoes_bytes_back() {
    let (addr, cert) = spawn_echo().await;
    let mut stream = connect(&addr, &cert).await;
    stream.write_all(b"hello, network").await.unwrap();

    let mut reply = [0u8; 14];
    stream.read_exact(&mut reply).await.unwrap();

    assert_eq!(&reply, b"hello, network");
}

#[tokio::test]
async fn serves_many_clients_concurrently() {
    let (addr, cert) = spawn_echo().await;
    let client_count: u8 = 32;
    let message_len = 1024;

    // Start all clients at once, each in its own task.
    let mut clients = Vec::new();

    for client_id in 0..client_count {
        let addr = addr.clone();
        let cert_der = cert.cert_der.clone();

        let client = tokio::spawn(async move {
            // Fill the message with this client's id.
            // If the server ever mixed up data, the reply won't match.
            let message = vec![client_id; message_len];
            let config = https::client_config(&[cert_der]).unwrap();
            let server_name = ServerName::try_from("localhost").unwrap();
            let tcp_stream = TcpStream::connect(&addr).await.unwrap();
            let mut stream = TlsConnector::from(config)
                .connect(server_name, tcp_stream)
                .await
                .unwrap();

            stream.write_all(&message).await.unwrap();

            let mut reply = vec![0u8; message_len];
            stream.read_exact(&mut reply).await.unwrap();

            assert_eq!(reply, message);
        });

        clients.push(client);
    }

    for client in clients {
        client.await.unwrap();
    }
}

#[tokio::test]
async fn silent_client_does_not_block_other_clients() {
    let (addr, cert) = spawn_echo().await;

    // Connects but never starts the TLS handshake, holding its slot open.
    let _silent = TcpStream::connect(&addr).await.unwrap();
    let mut stream = connect(&addr, &cert).await;
    stream.write_all(b"still works").await.unwrap();

    let mut reply = [0u8; 11];
    stream.read_exact(&mut reply).await.unwrap();

    assert_eq!(&reply, b"still works");
}

#[tokio::test]
async fn plaintext_client_gets_no_echo() {
    let (addr, _cert) = spawn_echo().await;
    let mut stream = TcpStream::connect(&addr).await.unwrap();
    stream.write_all(b"hello").await.unwrap();

    // The server expects a TLS handshake first. Whatever comes back isn't an echo.
    let mut buf = [0u8; 64];
    let read = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf)).await;
    let received = match read {
        Ok(Ok(n)) => &buf[..n],
        _ => &buf[..0],
    };

    assert_ne!(received, b"hello");
}

#[tokio::test]
async fn probe_measures_an_encrypted_connection() {
    let (addr, cert) = spawn_echo().await;
    let config = https::client_config(std::slice::from_ref(&cert.cert_der)).unwrap();
    let stats = tcp::probe(
        &addr,
        "localhost",
        config,
        3,
        Duration::from_secs(1),
        |_, _| {},
    )
    .await;

    assert_eq!(stats.sent, 3);
    assert_eq!(stats.received, 3);
    assert!(stats.min.is_some());
}

#[tokio::test]
async fn probe_rejects_a_certificate_it_does_not_trust() {
    let (addr, _cert) = spawn_echo().await;

    // This client trusts only the public web roots, not our self-signed cert.
    let config = https::client_config(&[]).unwrap();
    let mut errors = Vec::new();
    let stats = tcp::probe(
        &addr,
        "localhost",
        config,
        1,
        Duration::from_secs(1),
        |_, result| {
            if let Err(e) = result {
                errors.push(e.to_string());
            }
        },
    )
    .await;

    assert_eq!(stats.received, 0);
    assert!(
        errors[0].to_lowercase().contains("certificate"),
        "got: {errors:?}"
    );
}

#[tokio::test]
async fn probe_rejects_a_certificate_for_the_wrong_name() {
    let (addr, cert) = spawn_echo().await;
    let config = https::client_config(std::slice::from_ref(&cert.cert_der)).unwrap();
    let stats = tcp::probe(
        &addr,
        "wrong.example",
        config,
        1,
        Duration::from_secs(1),
        |_, _| {},
    )
    .await;

    assert_eq!(stats.received, 0);
}

#[tokio::test]
async fn probe_reports_a_closed_port_as_loss() {
    // Bind then drop to find a port that is very likely closed.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    drop(listener);

    let config = https::client_config(&[]).unwrap();

    let stats = tcp::probe(
        &addr,
        "localhost",
        config,
        1,
        Duration::from_millis(500),
        |_, _| {},
    )
    .await;

    assert_eq!(stats.received, 0);
    assert_eq!(stats.loss_percent(), 100.0);
}

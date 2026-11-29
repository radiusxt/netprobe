use netprobe::tcp;

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn spawn_echo() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();

    tokio::spawn(tcp::serve_echo(listener));
    addr
}

#[tokio::test]
async fn echoes_bytes_back() {
    let addr = spawn_echo().await;
    let mut stream = TcpStream::connect(&addr).await.unwrap();
    stream.write_all(b"hello, network").await.unwrap();

    let mut buf = [0u8; 14];
    stream.read_exact(&mut buf).await.unwrap();

    assert_eq!(&buf, b"hello, network");
}

#[tokio::test]
async fn serves_many_clients_concurrently() {
    let addr = spawn_echo().await;
    let client_count: u8 = 32;
    let message_len = 1024;

    // Start all clients at once, each in its own task.
    let mut clients = Vec::new();

    for client_id in 0..client_count {
        let addr = addr.clone();

        let client = tokio::spawn(async move {
            // Fill the message with this client's id.
            // If the server ever mixed up data, the reply won't match.
            let message = vec![client_id; message_len];

            let mut stream = TcpStream::connect(&addr).await.unwrap();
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
async fn probe_measures_a_listening_port() {
    let addr = spawn_echo().await;
    let stats = tcp::probe(&addr, 3, Duration::from_secs(1), |_, _| {}).await;

    assert_eq!(stats.sent, 3);
    assert_eq!(stats.received, 3);
    assert!(stats.min.is_some());
}

#[tokio::test]
async fn probe_reports_a_closed_port_as_loss() {
    // Bind then drop to find a port that is very likely closed.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    drop(listener);

    let stats = tcp::probe(&addr, 1, Duration::from_millis(500), |_, _| {}).await;

    assert_eq!(stats.received, 0);
    assert_eq!(stats.loss_percent(), 100.0);
}

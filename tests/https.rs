use netprobe::certs::{SelfSigned, generate_self_signed};
use netprobe::https::{self, Client, HttpsError, MAX_BODY_BYTES};

use rustls::pki_types::ServerName;

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;

const TIMEOUT: Duration = Duration::from_secs(5);

struct Fixture {
    addr: String,
    cert: SelfSigned,
}

impl Fixture {
    /// A client that trusts the fixture's self-signed certificate.
    fn trusting_client(&self) -> Client {
        let config = https::client_config(std::slice::from_ref(&self.cert.cert_der)).unwrap();
        Client::new(config, TIMEOUT)
    }
}

async fn spawn_server() -> Fixture {
    let cert = generate_self_signed(&["localhost".to_string()]).unwrap();
    let tls = https::server_config(vec![cert.cert_der.clone()], cert.key_der.clone_key()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();

    tokio::spawn(https::serve(listener, tls));
    Fixture { addr, cert }
}

/// Send raw bytes over a verified TLS connection and read until the server closes.
async fn raw_tls_exchange(fx: &Fixture, bytes: &[u8]) -> String {
    let config = https::client_config(std::slice::from_ref(&fx.cert.cert_der)).unwrap();
    let tcp = TcpStream::connect(&fx.addr).await.unwrap();
    let name = ServerName::try_from("localhost").unwrap();
    let mut stream = TlsConnector::from(config).connect(name, tcp).await.unwrap();
    stream.write_all(bytes).await.unwrap();
    let mut out = Vec::new();

    tokio::time::timeout(TIMEOUT, stream.read_to_end(&mut out))
        .await
        .expect("server should close the connection")
        .expect("server should close TLS cleanly (close_notify)");

    String::from_utf8_lossy(&out).into_owned()
}

#[tokio::test]
async fn health_check_over_tls() {
    let fx = spawn_server().await;
    let resp = fx
        .trusting_client()
        .request(&fx.addr, "localhost", "GET", "/health", b"")
        .await
        .unwrap();

    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, b"ok\n");
}

#[tokio::test]
async fn echo_returns_the_body() {
    let fx = spawn_server().await;
    let payload = vec![0xAB; 100_000];
    let resp = fx
        .trusting_client()
        .request(&fx.addr, "localhost", "POST", "/echo", &payload)
        .await
        .unwrap();

    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, payload);
}

#[tokio::test]
async fn unknown_path_is_404_and_wrong_method_is_405() {
    let fx = spawn_server().await;
    let client = fx.trusting_client();
    let missing = client
        .request(&fx.addr, "localhost", "GET", "/nope", b"")
        .await
        .unwrap();

    assert_eq!(missing.status, 404);

    let wrong = client
        .request(&fx.addr, "localhost", "DELETE", "/echo", b"")
        .await
        .unwrap();

    assert_eq!(wrong.status, 405);
    assert_eq!(wrong.header("allow"), Some("POST"));
}

#[tokio::test]
async fn keep_alive_serves_multiple_requests_per_connection() {
    let fx = spawn_server().await;
    let wire = "GET /health HTTP/1.1\r\nhost: t\r\n\r\n\
                GET /health HTTP/1.1\r\nhost: t\r\nconnection: close\r\n\r\n";
    let text = raw_tls_exchange(&fx, wire.as_bytes()).await;

    assert_eq!(text.matches("HTTP/1.1 200 OK").count(), 2);
}

#[tokio::test]
async fn garbage_gets_400_and_the_connection_is_closed() {
    let fx = spawn_server().await;
    let text = raw_tls_exchange(&fx, b"this is not http\r\n\r\n").await;

    assert!(text.starts_with("HTTP/1.1 400 Bad Request"), "got: {text}");
}

#[tokio::test]
async fn oversized_body_gets_413_without_reading_it() {
    let fx = spawn_server().await;
    let wire = format!(
        "POST /echo HTTP/1.1\r\ncontent-length: {}\r\n\r\n",
        MAX_BODY_BYTES + 1
    );
    let text = raw_tls_exchange(&fx, wire.as_bytes()).await;

    assert!(text.starts_with("HTTP/1.1 413"), "got: {text}");
}

// --- the TLS-specific guarantees ------------------------------------------

#[tokio::test]
async fn client_rejects_a_certificate_it_does_not_trust() {
    let fx = spawn_server().await;
    // Default client trusts only public web roots, not our self-signed cert.
    let client = Client::new(https::client_config(&[]).unwrap(), TIMEOUT);
    let err = client
        .request(&fx.addr, "localhost", "GET", "/health", b"")
        .await
        .unwrap_err();

    assert!(matches!(err, HttpsError::Io(_)), "got: {err}");
    assert!(
        err.to_string().to_lowercase().contains("certificate"),
        "got: {err}"
    );
}

#[tokio::test]
async fn client_rejects_a_certificate_for_the_wrong_name() {
    let fx = spawn_server().await;
    let err = fx
        .trusting_client()
        .request(&fx.addr, "not-localhost.example", "GET", "/health", b"")
        .await
        .unwrap_err();

    assert!(matches!(err, HttpsError::Io(_)), "got: {err}");
}

#[tokio::test]
async fn plaintext_http_to_a_tls_port_does_not_get_a_response() {
    let fx = spawn_server().await;
    let mut tcp = TcpStream::connect(&fx.addr).await.unwrap();
    tcp.write_all(b"GET /health HTTP/1.1\r\nhost: t\r\n\r\n")
        .await
        .unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(TIMEOUT, tcp.read_to_end(&mut out)).await;

    // The server speaks TLS first and whatever it sends back is
    // not a HTTP response nor the health-check body.
    assert!(!String::from_utf8_lossy(&out).contains("200 OK"));
}

#[tokio::test]
async fn one_bad_client_does_not_affect_others() {
    let fx = spawn_server().await;
    let _ = raw_tls_exchange(&fx, b"\xff\xfe\r\n\r\n").await;
    let resp = fx
        .trusting_client()
        .request(&fx.addr, "localhost", "GET", "/health", b"")
        .await
        .unwrap();

    assert_eq!(resp.status, 200);
}

#[tokio::test]
async fn client_rejects_invalid_input_before_touching_the_network() {
    let client = Client::new(https::client_config(&[]).unwrap(), TIMEOUT);
    let bad = |path: &'static str| {
        let client = client.clone();
        async move {
            client
                .request("127.0.0.1:1", "localhost", "GET", path, b"")
                .await
        }
    };

    assert!(matches!(
        bad("/a b").await.unwrap_err(),
        HttpsError::Malformed(_)
    ));
    assert!(matches!(
        bad("/a\r\nx: y").await.unwrap_err(),
        HttpsError::Malformed(_)
    ));

    let err = client
        .request("127.0.0.1:1", "not a valid name!", "GET", "/", b"")
        .await
        .unwrap_err();

    assert!(matches!(err, HttpsError::Malformed(_)));
}

#[tokio::test]
async fn config_loading_reports_bad_pem_files() {
    let dir = std::env::temp_dir().join(format!("netprobe-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let junk = dir.join("junk.pem");
    std::fs::write(&junk, "not a pem file").unwrap();

    assert!(https::load_server_config(&junk, &junk).is_err());
    assert!(https::load_server_config(&dir.join("missing.pem"), &junk).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

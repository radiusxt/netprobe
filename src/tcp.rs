//! A TCP server with TLS encryption and a connect-latency probe.
//! Requires certificate and private key.

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ServerConfig};

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::server::TlsStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::stats::LatencyStats;

/// Maximum handshake timeout.
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Accept connections forever and echo every TLS-encrypted byte back to the sender.
/// Each connection runs in its own task.
/// Transient `accept` errors are logged and retried rather than taking the server down.
pub async fn serve_echo(listener: TcpListener, tls: Arc<ServerConfig>) -> io::Result<()> {
    let acceptor = TlsAcceptor::from(tls);

    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(conn) => conn,
            Err(e) => {
                eprintln!("tcp-echo: accept failed: {e}");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };

        let acceptor = acceptor.clone();

        tokio::spawn(async move {
            // Handshake runs inside task
            match tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await {
                Ok(Ok(tls_stream)) => echo(tls_stream, peer).await,
                Ok(Err(e)) => eprintln!("tcp-echo: TLS handshake with {peer} failed: {e}"),
                Err(_) => eprintln!("tcp-echo: TLS handshake with {peer} timed out"),
            }
        });
    }
}

/// Copy everything the peer sends straight back to it until it hangs up.
async fn echo(stream: TlsStream<TcpStream>, peer: SocketAddr) {
    let (mut reader, mut writer) = tokio::io::split(stream);

    if let Err(e) = tokio::io::copy(&mut reader, &mut writer).await {
        eprintln!("tcp-echo: connection from {peer} failed: {e}");
    }

    let _ = writer.shutdown().await;
}

/// Connection time to establish a TCP connection to `addr`.
pub async fn connect_latency(
    addr: &str,
    server_name: &str,
    connector: &TlsConnector,
    timeout: Duration,
) -> io::Result<Duration> {
    let name = ServerName::try_from(server_name.to_owned())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid server name"))?;

    let start = Instant::now();
    let mut stream = tokio::time::timeout(timeout, async {
        let tcp = TcpStream::connect(addr).await?;
        connector.connect(name, tcp).await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "connect timed out"))??;

    let elapsed = start.elapsed();
    let _ = stream.shutdown().await;
    Ok(elapsed)
}

/// Probe `addr` `count` times, calling `on_result` after and return a summary.
pub async fn probe(
    addr: &str,
    server_name: &str,
    tls: Arc<ClientConfig>,
    count: u32,
    timeout: Duration,
    mut on_result: impl FnMut(u32, &io::Result<Duration>),
) -> LatencyStats {
    let connector = TlsConnector::from(tls);
    let mut samples = Vec::new();

    for seq in 0..count {
        let result = connect_latency(addr, server_name, &connector, timeout).await;
        on_result(seq, &result);

        if let Ok(rtt) = result {
            samples.push(rtt);
        }

        if seq + 1 < count {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    LatencyStats::from_samples(count as usize, &samples)
}

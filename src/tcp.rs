//! A TCP echo server and a connect-latency probe.

use std::io;
use std::time::{Duration, Instant};

use tokio::net::{TcpListener, TcpStream};

use crate::stats::LatencyStats;

/// Accept connections forever and echo every byte back to the sender.
/// Each connection runs in its own task.
/// Transient `accept` errors are logged and retried rather than taking the server down.
pub async fn serve_echo(listener: TcpListener) -> io::Result<()> {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(conn) => conn,
            Err(e) => {
                eprintln!("tcp-echo: accept failed: {e}");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };

        tokio::spawn(async move {
            let (mut reader, mut writer) = stream.into_split();

            if let Err(e) = tokio::io::copy(&mut reader, &mut writer).await {
                eprintln!("tcp-echo: connection from {peer} failed: {e}");
            }
        });
    }
}

/// Connection time to establish a TCP connection to `addr`.
pub async fn connect_latency(addr: &str, timeout: Duration) -> io::Result<Duration> {
    let start = Instant::now();
    let stream = tokio::time::timeout(timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "connect timed out"))??;

    let elapsed = start.elapsed();
    drop(stream);
    Ok(elapsed)
}

/// Probe `addr` `count` times, calling `on_result` after and return a summary.
pub async fn probe(
    addr: &str,
    count: u32,
    timeout: Duration,
    mut on_result: impl FnMut(u32, &io::Result<Duration>),
) -> LatencyStats {
    let mut samples = Vec::new();

    for seq in 0..count {
        let result = connect_latency(addr, timeout).await;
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

//! A UDP server and a round-trip probe.

use std::io;
use std::time::{Duration, Instant};

use tokio::net::{UdpSocket, lookup_host};
use tokio::time::timeout_at;

use crate::stats::LatencyStats;

// Tag for packet start
const MAGIC: &[u8; 4] = b"NPRB";
const PROBE_LEN: usize = 8;

/// Encode probe datagram with magic bytes to detect for netprobe.
pub fn encode_probe(seq: u32) -> [u8; PROBE_LEN] {
    let mut buf = [0u8; PROBE_LEN];

    buf[..4].copy_from_slice(MAGIC);
    buf[4..].copy_from_slice(&seq.to_be_bytes());
    buf
}

/// Decode probe datagram, returning its sequence number
/// or `None` if the bytes are not a well-formed probe.
pub fn decode_probe(buf: &[u8]) -> Option<u32> {
    if buf.len() != PROBE_LEN || &buf[..4] != MAGIC {
        return None;
    }

    let seq: [u8; 4] = buf[4..].try_into().ok()?;
    Some(u32::from_be_bytes(seq))
}

/// Echo every datagram back to its sender.
/// This fn can be modified to do more useful things.
pub async fn serve_echo(socket: UdpSocket) -> io::Result<()> {
    // Largest possible UDP payload.
    let mut buf = vec![0u8; 65_535];

    loop {
        let (len, peer) = match socket.recv_from(&mut buf).await {
            Ok(received) => received,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionRefused
                ) =>
            {
                continue;
            }
            Err(e) => return Err(e),
        };

        if let Err(e) = socket.send_to(&buf[..len], peer).await {
            eprintln!("udp-echo: failed to reply to {peer}: {e}");
        }
    }
}

/// Send one probe on a *connected* socket and wait for the matching reply.
pub async fn ping_once(socket: &UdpSocket, seq: u32, timeout: Duration) -> io::Result<Duration> {
    let start = Instant::now();
    let deadline = tokio::time::Instant::now() + timeout;
    socket.send(&encode_probe(seq)).await?;

    let mut buf = [0u8; 64];

    loop {
        match timeout_at(deadline, socket.recv(&mut buf)).await {
            Err(_) => return Err(io::Error::new(io::ErrorKind::TimedOut, "no reply")),
            Ok(Err(e)) => return Err(e),
            Ok(Ok(len)) => {
                if decode_probe(&buf[..len]) == Some(seq) {
                    return Ok(start.elapsed());
                }
            }
        }
    }
}

/// Ping `host:port` `count` times, calling `on_result` after each
/// probe and return a summary. Probes are `interval` apart.
pub async fn ping(
    target: &str,
    count: u32,
    timeout: Duration,
    interval: Duration,
    mut on_result: impl FnMut(u32, &io::Result<Duration>),
) -> io::Result<LatencyStats> {
    let addr = lookup_host(target).await?.next().ok_or_else(|| {
        io::Error::new(io::ErrorKind::NotFound, "target resolved to no addresses")
    })?;

    let bind = if addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };

    let socket = UdpSocket::bind(bind).await?;
    socket.connect(addr).await?;

    let mut samples = Vec::new();

    for seq in 0..count {
        let result = ping_once(&socket, seq, timeout).await;
        on_result(seq, &result);

        if let Ok(rtt) = result {
            samples.push(rtt);
        }

        if seq + 1 < count {
            tokio::time::sleep(interval).await;
        }
    }

    Ok(LatencyStats::from_samples(count as usize, &samples))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_round_trips() {
        for seq in [0, 1, 255, 65_536, u32::MAX] {
            assert_eq!(decode_probe(&encode_probe(seq)), Some(seq));
        }
    }

    #[test]
    fn rejects_malformed_probes() {
        assert_eq!(decode_probe(b""), None);
        assert_eq!(decode_probe(b"NPRB"), None);
        assert_eq!(decode_probe(b"XXXX\0\0\0\x01"), None);
        assert_eq!(decode_probe(b"NPRB\0\0\0\x01\x00"), None);
    }
}

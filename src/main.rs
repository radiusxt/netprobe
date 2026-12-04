//! Main program loop

use clap::{Parser, Subcommand};

use netprobe::{certs, https, tcp, udp};

use std::error::Error;
use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{TcpListener, UdpSocket};

#[derive(Parser)]
#[command(name = "netprobe", version, about = "HTTPS/TCP/UDP networking toolkit")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate a self-signed dev certificate (cert.pem) and private key (key.pem).
    GenCert {
        /// Directory to write the files into (created if missing)
        #[arg(long, default_value = "certs")]
        dir: PathBuf,
        /// DNS names or IP addresses the certificate is valid for
        #[arg(long = "name", default_values_t = ["localhost".to_string(), "127.0.0.1".to_string()])]
        names: Vec<String>,
    },

    /// Run the HTTPS server (GET /health, POST /echo)
    HttpsServe {
        #[arg(long, default_value = "127.0.0.1:8443")]
        bind: String,

        /// PEM certificate chain
        #[arg(long, default_value = "certs/cert.pem")]
        cert: PathBuf,

        /// PEM private key
        #[arg(long, default_value = "certs/key.pem")]
        key: PathBuf,
    },

    /// Issue an HTTPS GET and print the response
    HttpsGet {
        addr: String,
        #[arg(default_value = "/")]
        path: String,

        /// Name the certificate must be valid for
        #[arg(long)]
        server_name: Option<String>,

        /// Extra PEM certificate to trust
        #[arg(long)]
        ca_cert: Option<PathBuf>,
        #[arg(long, default_value_t = 5000)]
        timeout_ms: u64,
    },

    /// Run a TCP server with TLS encryption
    TcpEcho {
        #[arg(long, default_value = "127.0.0.1:7000")]
        bind: String,

        /// PEM certificate chain
        #[arg(long, default_value = "certs/cert.pem")]
        cert: PathBuf,

        /// PEM private key
        #[arg(long, default_value = "certs/key.pem")]
        key: PathBuf,
    },

    /// Measure TCP+TLS connection latency to `host:port`
    TcpProbe {
        addr: String,
        #[arg(short, long, default_value_t = 4)]
        count: u32,

        #[arg(long, default_value_t = 1000)]
        timeout_ms: u64,

        /// Name the certificate must be valid for
        #[arg(long)]
        server_name: Option<String>,

        /// Extra PEM certificate to trust
        #[arg(long)]
        ca_cert: Option<PathBuf>,
    },

    /// Run a UDP server
    UdpEcho {
        #[arg(long, default_value = "127.0.0.1:7001")]
        bind: String,
    },

    /// Measure UDP round-trip time to a host:port
    UdpPing {
        addr: String,
        #[arg(short, long, default_value_t = 4)]
        count: u32,

        #[arg(long, default_value_t = 1000)]
        timeout_ms: u64,
    },
}

/// Run a server until it fails or the user interrupts with SIGINT.
async fn until_ctrl_c(server: impl Future<Output = io::Result<()>>) -> io::Result<()> {
    tokio::select! {
        result = server => result,
        _ = tokio::signal::ctrl_c() => {
            eprintln!("shutting down");
            Ok(())
        }
    }
}

/// Private keys shouldn't be readable by other users.
fn restrict_permissions(path: &std::path::Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }

    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// TLS client settings
fn tls_client_config(ca_cert: Option<&Path>) -> Result<Arc<rustls::ClientConfig>, Box<dyn Error>> {
    let extra_roots = match ca_cert {
        Some(path) => https::load_certs(path)?,
        None => Vec::new(),
    };

    Ok(https::client_config(&extra_roots)?)
}

fn show(seq: u32, result: &io::Result<Duration>) {
    match result {
        Ok(rtt) => println!("seq={seq} time={:.3} ms", rtt.as_secs_f64() * 1000.0),
        Err(e) => println!("seq={seq} failed: {e}"),
    }
}

async fn run(cli: Cli) -> Result<bool, Box<dyn Error>> {
    match cli.command {
        Command::GenCert { dir, names } => {
            std::fs::create_dir_all(&dir)?;

            let generated = certs::generate_self_signed(&names)?;
            let cert_path = dir.join("cert.pem");
            let key_path = dir.join("key.pem");

            std::fs::write(&cert_path, generated.cert_pem)?;
            std::fs::write(&key_path, generated.key_pem)?;
            restrict_permissions(&key_path)?;

            println!("wrote {} and {}", cert_path.display(), key_path.display());
            println!("valid for: {}", names.join(", "));
        }

        Command::HttpsGet {
            addr,
            path,
            server_name,
            ca_cert,
            timeout_ms,
        } => {
            let extra_roots = match &ca_cert {
                Some(path) => https::load_certs(path)?,
                None => Vec::new(),
            };

            let client = https::Client::new(
                https::client_config(&extra_roots)?,
                Duration::from_millis(timeout_ms),
            );

            let server_name = server_name.unwrap_or_else(|| https::host_of(&addr).to_string());
            let started = std::time::Instant::now();
            let response = client
                .request(&addr, &server_name, "GET", &path, b"")
                .await?;

            eprintln!(
                "HTTPS {} in {:.1} ms",
                response.status,
                started.elapsed().as_secs_f64() * 1000.0
            );

            println!("{}", String::from_utf8_lossy(&response.body));
            return Ok(response.status < 400);
        }

        Command::HttpsServe { bind, cert, key } => {
            let tls = https::load_server_config(&cert, &key)?;
            let listener = TcpListener::bind(&bind).await?;

            println!("https listening on {}", listener.local_addr()?);
            until_ctrl_c(https::serve(listener, tls)).await?;
        }

        Command::TcpEcho { bind, cert, key } => {
            let config = https::load_server_config(&cert, &key)?;
            let listener = TcpListener::bind(&bind).await?;

            println!("tcp echo (TLS) listening on {}", listener.local_addr()?);
            until_ctrl_c(tcp::serve_echo(listener, config)).await?;
        }

        Command::TcpProbe {
            addr,
            count,
            timeout_ms,
            server_name,
            ca_cert,
        } => {
            let timeout = Duration::from_millis(timeout_ms);
            let config = tls_client_config(ca_cert.as_deref())?;
            let server_name = server_name.unwrap_or_else(|| https::host_of(&addr).to_string());
            let stats = tcp::probe(&addr, &server_name, config, count, timeout, show).await;

            println!("--- {addr} tcp+tls probe ---\n{stats}");
            return Ok(stats.received > 0);
        }

        Command::UdpEcho { bind } => {
            let socket = UdpSocket::bind(&bind).await?;
            println!("udp echo listening on {}", socket.local_addr()?);
            until_ctrl_c(udp::serve_echo(socket)).await?;
        }

        Command::UdpPing {
            addr,
            count,
            timeout_ms,
        } => {
            let stats = udp::ping(
                &addr,
                count,
                Duration::from_millis(timeout_ms),
                Duration::from_millis(500),
                show,
            )
            .await?;

            println!("--- {addr} udp ping ---\n{stats}");
            return Ok(stats.received > 0);
        }
    }

    Ok(true)
}

#[tokio::main]
async fn main() -> ExitCode {
    match run(Cli::parse()).await {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

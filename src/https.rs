//! A small HTTPS server and client implementation using TLS.

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig};

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{
    AsyncBufRead,
    AsyncBufReadExt,
    AsyncRead,
    AsyncReadExt,
    AsyncWrite,
    AsyncWriteExt,
    BufReader,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio_rustls::{TlsAcceptor, TlsConnector};

/// Maximum request size including headers.
pub const MAX_HEAD_BYTES: usize = 16 * 1024;
/// Maximum body size.
pub const MAX_BODY_BYTES: usize = 1024 * 1024;
/// Maximum idle time.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum handshake timeout.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum number of concurrent connections.
pub const MAX_CONNECTIONS: usize = 1024;

// Errors

#[derive(Debug)]
pub enum HttpsError {
    /// Underlying socket error.
    Io(io::Error),
    /// Malformed request.
    Malfromed(&'static str),
    /// Size limits exceeded.
    TooLarge,
    /// Unexpected EOF.
    UnexpectedEof,
}

impl fmt::Display for HttpsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HttpsError::Io(e) => write!(f, "IO error: {}", e),
            HttpsError::Malfromed(s) => write!(f, "Malformed request: {}", s),
            HttpsError::TooLarge => write!(f, "Size limits exceeded"),
            HttpsError::UnexpectedEof => write!(f, "Unexpected EOF"),
        }
    }
}

impl std::error::Error for HttpsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            HttpsError::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for HttpsError {
    fn from(e: io::Error) -> Self {
        HttpsError::Io(e)
    }
}

// Messages

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Request {
    pub method: String,
    pub path: String,
    pub version: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

impl Request {
    /// Case-insensitive header lookup.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(&name.to_ascii_lowercase()).map(String::as_str)
    }

    /// Whether the connection should be closed after answering this request.
    pub fn wants_close(&self) -> bool {
        match self.header("connection") {
            Some(v) => v.eq_ignore_ascii_case("close"),
            None => self.version == "HTTP/1.0",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn new(status: u16, content_type: &str, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            headers: vec![("content-type".to_string(), content_type.to_string())],
            body: body.into(),
        }
    }

    pub fn text(status: u16, body: &str) -> Self {
        Self::new(status, "text/plain; charset=utf-8", body)
    }

    pub fn with_header(mut self, name: &str, value: &str) -> Self {
        debug_assert!(
            !name.contains(['\r', '\n']) && !value.contains(['\r', '\n']),
            "header injection"
        );

        self.headers.push((name.to_string(), value.to_string()));
        self
    }

    /// Case-insensitive header lookup.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Serialise to wire format.
    pub fn to_bytes(&self, close: bool) -> Vec<u8> {
        let mut out = format!(
            "HTTP/1.1 {} {}\r\n",
            self.status,
            reason(self.status)
        ).into_bytes();

        for (name, value) in &self.headers {
            out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
        }

        let connection = if close { "close" } else { "keep-alive" };
        out.extend_from_slice(
            format!(
                "content-length: {}\r\nconnection: {connection}\r\n\r\n",
                self.body.len()
            )
            .as_bytes(),
        );
        out.extend_from_slice(&self.body);
        out
    }
}

/// Status response with string
fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        500 => "Internal Server Error",
        _ => "Unknown",
    }
}

// Parsing

/// Read one line (without line ending), spending at most `budget` bytes.
/// Returns `Ok(None)` on a clean EOF before any byte of the line arrived.
async fn read_line<R>(
    reader: &mut R, budget: &mut usize
) -> Result<Option<String>, HttpsError> where R: AsyncBufRead + Unpin {
    if *budget == 0 {
        return Err(HttpsError::TooLarge);
    }

    let mut buf = Vec::new();
    let n = (&mut *reader)
        .take(*budget as u64)
        .read_until(b'\n', &mut buf)
        .await?;

    if n == 0 {
        return Ok(None);
    }

    if buf.last() != Some(&b'\n') {
        // Either the budget ran out mid-line or the peer hung up mid-line.
        return Err(if n >= *budget {
            HttpsError::TooLarge
        } else {
            HttpsError::UnexpectedEof
        });
    }

    *budget -= n;
    let line = String::from_utf8(buf)
        .map_err(|_| HttpsError::Malformed("line is not UTF-8"))?;
    Ok(Some(line.trim_end_matches(['\r', '\n']).to_string()))
}

/// Read the request header and check for formatting issues.
async fn read_headers<R>(
    reader: &mut R, budget: &mut usize,
) -> Result<HashMap<String, String>, HttpsError> where R: AsyncBufRead + Unpin {
    let mut headers = HashMap::new();
    
    loop {
        let line = read_line(reader, budget)
            .await?
            .ok_or(HttpsError::UnexpectedEof)?;

        if line.is_empty() {
            return Ok(headers);
        }

        let (name, value) = line
            .split_once(':')
            .ok_or(HttpsError::Malformed("header line without ':'"))?;

        if name.is_empty() || name.contains(char::is_whitespace) {
            return Err(H
                
        let name = name.to_ascii_lowercase();
        let duplicate = headers.insert(name.clone(), value.trim().to_string());

        // Conflicting Content-Length values are another smuggling vector.
        if duplicate.is_some() && name == "content-length" {
            return Err(HttpsError::Malformed("duplicate content-length"));
        }
    }
}

/// Read request body with byte limit from header.
/// Returns `Ok(body)` on clean EOF.
async fn read_body<R>(
    reader: &mut R, headers: &HashMap<String, String>, read_to_eof: bool,
) -> Result<Vec<u8>, HttpsError> where R: AsyncBufRead + Unpin {
    if headers.contains_key("transfer-encoding") {
        return Err(HttpsError::Malformed("transfer-encoding is not supported"));
    }

    let Some(raw_len) = headers.get("content-length") else {
        if !read_to_eof {
            return Ok(Vec::new());
        }

        // Response without a length: the body runs until the peer closes.
        let mut body = Vec::new();
        (&mut *reader)
            .take(MAX_BODY_BYTES as u64 + 1)
            .read_to_end(&mut body)
            .await?;

        if body.len() > MAX_BODY_BYTES {
            return Err(HttpsError::TooLarge);
        }

        return Ok(body);
    };

    if raw_len.is_empty() || !raw_len.bytes().all(|b| b.is_ascii_digit()) {
        return Err(HttpsError::Malformed("invalid content-length"));
    }

    let len: usize = raw_len
        .parse()
        .map_err(|_| HttpsError::Malformed("invalid content-length"))?;

    if len > MAX_BODY_BYTES {
        return Err(HttpsError::TooLarge);
    }

    let mut body = vec![0u8; len];
    reader.read_exact(&mut body).await.map_err(|e| {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            HttpsError::UnexpectedEof
        } else {
            HttpsError::Io(e)
        }
    })?;

    Ok(body)
}

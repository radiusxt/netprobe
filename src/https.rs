//! A small HTTPS server and client implementation using TLS.

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig};

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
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
    Malformed(&'static str),
    /// Size limits exceeded.
    TooLarge,
    /// Unexpected EOF.
    UnexpectedEof,
}

impl fmt::Display for HttpsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HttpsError::Io(e) => write!(f, "IO error: {}", e),
            HttpsError::Malformed(s) => write!(f, "Malformed request: {}", s),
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
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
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
        let mut out = format!("HTTP/1.1 {} {}\r\n", self.status, reason(self.status)).into_bytes();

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
async fn read_line<R>(reader: &mut R, budget: &mut usize) -> Result<Option<String>, HttpsError>
where
    R: AsyncBufRead + Unpin,
{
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
        // Either budget ran out mid-line or the peer hung up mid-line.
        return Err(if n >= *budget {
            HttpsError::TooLarge
        } else {
            HttpsError::UnexpectedEof
        });
    }

    *budget -= n;
    let line = String::from_utf8(buf).map_err(|_| HttpsError::Malformed("line is not UTF-8"))?;
    Ok(Some(line.trim_end_matches(['\r', '\n']).to_string()))
}

/// Read the request header and check for formatting issues.
async fn read_headers<R>(
    reader: &mut R,
    budget: &mut usize,
) -> Result<HashMap<String, String>, HttpsError>
where
    R: AsyncBufRead + Unpin,
{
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
            return Err(HttpsError::Malformed("invalid header name"));
        }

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
    reader: &mut R,
    headers: &HashMap<String, String>,
    read_to_eof: bool,
) -> Result<Vec<u8>, HttpsError>
where
    R: AsyncBufRead + Unpin,
{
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

/// Read one HTTPS request.
/// Returns `Ok(None)` if the peer closed the connection cleanly.
pub async fn read_request<R>(reader: &mut R) -> Result<Option<Request>, HttpsError>
where
    R: AsyncBufRead + Unpin,
{
    let mut budget = MAX_HEAD_BYTES;
    let Some(request_line) = read_line(reader, &mut budget).await? else {
        return Ok(None);
    };

    let mut parts = request_line.split(' ');

    let (Some(method), Some(path), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(HttpsError::Malformed("request line must have 3 parts"));
    };

    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(HttpsError::Malformed("invalid method"));
    }

    if !path.starts_with('/') {
        return Err(HttpsError::Malformed("path must start with '/'"));
    }

    if version != "HTTP/1.0" && version != "HTTP/1.1" {
        return Err(HttpsError::Malformed("unsupported HTTP version"));
    }

    let headers = read_headers(reader, &mut budget).await?;
    let body = read_body(reader, &headers, false).await?;
    Ok(Some(Request {
        method: method.to_string(),
        path: path.to_string(),
        version: version.to_string(),
        headers,
        body,
    }))
}

/// Read one response on the client side.
/// Bodies without a `content-length` are read until the server closes the connection.
pub async fn read_response<R>(reader: &mut R) -> Result<Response, HttpsError>
where
    R: AsyncBufRead + Unpin,
{
    let mut budget = MAX_HEAD_BYTES;
    let status_line = read_line(reader, &mut budget)
        .await?
        .ok_or(HttpsError::UnexpectedEof)?;

    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().unwrap_or("");

    if !version.starts_with("HTTP/1.") {
        return Err(HttpsError::Malformed("bad status line"));
    }

    let status: u16 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or(HttpsError::Malformed("invalid status code"))?;

    let headers = read_headers(reader, &mut budget).await?;
    let body = read_body(reader, &headers, true).await?;
    Ok(Response {
        status,
        headers: headers.into_iter().collect(),
        body,
    })
}

// Routing

fn method_not_allowed(allow: &str) -> Response {
    Response::text(405, "method not allowed\n").with_header("allow", allow)
}

/// Map a request to a response.
/// * `GET /health`: liveness check.
/// * `POST /echo`: echoes the request body back.
pub fn route(req: &Request) -> Response {
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/health") => Response::text(200, "ok\n"),
        ("POST", "/echo") => Response::new(200, "application/octet-stream", req.body.clone()),
        (_, "/health") => method_not_allowed("GET"),
        (_, "/echo") => method_not_allowed("POST"),
        _ => Response::text(404, "not found\n"),
    }
}

/// The request/response loop, independent of how the bytes are carried.
async fn serve_requests<R, W>(reader: &mut R, writer: &mut W) -> Result<(), HttpsError>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    loop {
        let parsed = match tokio::time::timeout(IDLE_TIMEOUT, read_request(reader)).await {
            Err(_elapsed) => return Ok(()),
            Ok(parsed) => parsed,
        };

        let request = match parsed {
            Ok(Some(request)) => request,
            Ok(None) => return Ok(()),
            Err(err) => {
                let status = match &err {
                    HttpsError::Malformed(_) => 400,
                    HttpsError::TooLarge => 413,
                    // Peer is gone or the socket is broken.
                    HttpsError::UnexpectedEof | HttpsError::Io(_) => return Err(err),
                };

                let body = format!("{err}\n");
                writer
                    .write_all(&Response::text(status, &body).to_bytes(true))
                    .await?;
                writer.flush().await?;
                return Err(err);
            }
        };

        let close = request.wants_close();
        writer.write_all(&route(&request).to_bytes(close)).await?;
        writer.flush().await?;

        if close {
            return Ok(());
        }
    }
}

/// Serve HTTPS on one established connection until the peer leaves,
/// asks for `Connection: close`, idles out, or sends something invalid.
pub async fn handle_connection<S>(stream: S) -> Result<(), HttpsError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (reader, mut writer) = tokio::io::split(stream);
    let mut reader = BufReader::new(reader);
    let result = serve_requests(&mut reader, &mut writer).await;
    // Close our side cleanly. Over TLS this sends `close_notify`.
    let _ = writer.shutdown().await;
    result
}

/// Accept TCP connections with TLS handshakes and serve HTTPS over the resulting stream.
/// At most [`MAX_CONNECTIONS`] are served concurrently with time-limited handshakes.
pub async fn serve(listener: TcpListener, tls: Arc<ServerConfig>) -> io::Result<()> {
    let acceptor = TlsAcceptor::from(tls);
    let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));

    loop {
        let permit = permits
            .clone()
            .acquire_owned()
            .await
            .expect("semaphore is never closed");
            
        let (stream, peer) = match listener.accept().await {
            Ok(conn) => conn,
            Err(e) => {
                eprintln!("https: accept failed: {e}");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };

        let acceptor = acceptor.clone();

        tokio::spawn(async move {
            let _permit = permit; // released when this task ends, however it ends
            let tls_stream =
                match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await {
                    Ok(Ok(tls_stream)) => tls_stream,
                    Ok(Err(e)) => {
                        eprintln!("https: TLS handshake with {peer} failed: {e}");
                        return;
                    }
                    Err(_) => {
                        eprintln!("https: TLS handshake with {peer} timed out");
                        return;
                    }
                };

            if let Err(e) = handle_connection(tls_stream).await {
                eprintln!("https: connection from {peer} ended: {e}");
            }
        });
    }
}

// TLS Config

fn tls_error(e: impl std::error::Error + Send + Sync + 'static) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e)
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Build a server config from a certificate chain and its private key.
pub fn server_config(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> io::Result<Arc<ServerConfig>> {
    let config = ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(tls_error)?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(tls_error)?;
    Ok(Arc::new(config))
}

/// Load a PEM certificate chain and private key from disk.
pub fn load_server_config(cert_path: &Path, key_path: &Path) -> io::Result<Arc<ServerConfig>> {
    let certs = CertificateDer::pem_file_iter(cert_path)
        .map_err(tls_error)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(tls_error)?;

    if certs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "certificate file contains no certificates",
        ));
    }

    let key = PrivateKeyDer::from_pem_file(key_path).map_err(tls_error)?;
    server_config(certs, key)
}

/// Client config trusting the standard public web roots with any `extra_roots`,
/// (a self-signed development certificate).
pub fn client_config(extra_roots: &[CertificateDer<'static>]) -> io::Result<Arc<ClientConfig>> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    for cert in extra_roots {
        roots.add(cert.clone()).map_err(tls_error)?;
    }

    let config = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(tls_error)?
        .with_root_certificates(roots)
        .with_no_client_auth();

    Ok(Arc::new(config))
}

/// Load PEM certificates from disk.
pub fn load_certs(path: &Path) -> io::Result<Vec<CertificateDer<'static>>> {
    CertificateDer::pem_file_iter(path)
        .map_err(tls_error)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(tls_error)
}

// Client

/// A HTTPS client with certificate verification.
#[derive(Clone)]
pub struct Client {
    connector: TlsConnector,
    timeout: Duration,
}

impl Client {
    pub fn new(config: Arc<ClientConfig>, timeout: Duration) -> Self {
        Self {
            connector: TlsConnector::from(config),
            timeout,
        }
    }

    /// Perform a single request.
    /// `addr` is where to connect `host:port` and `server_name` is the name
    /// the certificate must be valid for.
    /// The whole exchange including handshake must finish within the client's timeout.
    pub async fn request(
        &self,
        addr: &str,
        server_name: &str,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> Result<Response, HttpsError> {
        if !method.bytes().all(|b| b.is_ascii_uppercase()) || method.is_empty() {
            return Err(HttpsError::Malformed("invalid method"));
        }

        if !path.starts_with('/') || path.bytes().any(|b| b.is_ascii_control() || b == b' ') {
            return Err(HttpsError::Malformed("invalid path"));
        }

        let name = ServerName::try_from(server_name.to_owned())
            .map_err(|_| HttpsError::Malformed("invalid server name"))?;

        let exchange = async {
            let tcp = TcpStream::connect(addr).await?;
            let mut stream = self.connector.connect(name, tcp).await?;
            let head = format!(
                "{method} {path} HTTP/1.1\r\n\
                host: {addr}\r\n\
                connection: close\r\n\
                content-length: {}\r\n\r\n",
                body.len()
            );

            stream.write_all(head.as_bytes()).await?;
            stream.write_all(body).await?;
            stream.flush().await?;
            read_response(&mut BufReader::new(stream)).await
        };

        tokio::time::timeout(self.timeout, exchange)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "request timed out"))?
    }
}

/// Best-effort extraction of the host in `host:port` used as the default TLS server name.
pub fn host_of(addr: &str) -> &str {
    let host = addr.rsplit_once(':').map_or(addr, |(host, _)| host);
    host.trim_start_matches('[').trim_end_matches(']')
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn parse(raw: &str) -> Result<Option<Request>, HttpsError> {
        let mut reader = raw.as_bytes();
        read_request(&mut reader).await
    }

    #[tokio::test]
    async fn parses_a_get_request() {
        let req = parse("GET /health HTTP/1.1\r\nHost: example.com\r\nX-Thing:  spaced  \r\n\r\n")
            .await
            .unwrap()
            .unwrap();

        assert_eq!(req.method, "GET");
        assert_eq!(req.path, "/health");
        assert_eq!(req.version, "HTTP/1.1");
        assert_eq!(req.header("HOST"), Some("example.com"));
        assert_eq!(req.header("x-thing"), Some("spaced"));
        assert!(req.body.is_empty());
        assert!(!req.wants_close());
    }

    #[tokio::test]
    async fn parses_a_post_body() {
        let req = parse("POST /echo HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello")
            .await
            .unwrap()
            .unwrap();

        assert_eq!(req.body, b"hello");
    }

    #[tokio::test]
    async fn tolerates_bare_lf_line_endings() {
        let req = parse("GET / HTTP/1.1\nhost: x\n\n").await.unwrap().unwrap();
        assert_eq!(req.header("host"), Some("x"));
    }

    #[tokio::test]
    async fn clean_eof_is_not_an_error() {
        assert!(parse("").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn rejects_bad_request_lines() {
        for raw in [
            "GET /\r\n\r\n",
            "GET / HTTP/1.1 extra\r\n\r\n",
            "get / HTTP/1.1\r\n\r\n",
            "GET nope HTTP/1.1\r\n\r\n",
            "GET / HTTP/2.0\r\n\r\n",
        ] {
            assert!(
                matches!(parse(raw).await, Err(HttpsError::Malformed(_))),
                "should reject {raw:?}"
            );
        }
    }

    #[tokio::test]
    async fn rejects_bad_headers() {
        assert!(matches!(
            parse("GET / HTTP/1.1\r\nno-colon\r\n\r\n").await,
            Err(HttpsError::Malformed(_))
        ));
        assert!(matches!(
            parse("GET / HTTP/1.1\r\nbad name: x\r\n\r\n").await,
            Err(HttpsError::Malformed(_))
        ));
    }

    #[tokio::test]
    async fn rejects_smuggling_vectors() {
        assert!(matches!(
            parse("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n").await,
            Err(HttpsError::Malformed(_))
        ));
        assert!(matches!(
            parse("POST / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab").await,
            Err(HttpsError::Malformed(_))
        ));
        assert!(matches!(
            parse("POST / HTTP/1.1\r\nContent-Length: +1\r\n\r\na").await,
            Err(HttpsError::Malformed(_))
        ));
    }

    #[tokio::test]
    async fn enforces_size_limits() {
        let huge_header = format!(
            "GET / HTTP/1.1\r\nx: {}\r\n\r\n",
            "a".repeat(MAX_HEAD_BYTES)
        );
        assert!(matches!(
            parse(&huge_header).await,
            Err(HttpsError::TooLarge)
        ));

        let huge_body = format!(
            "POST / HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
            MAX_BODY_BYTES + 1
        );
        assert!(matches!(parse(&huge_body).await, Err(HttpsError::TooLarge)));
    }

    #[tokio::test]
    async fn truncated_messages_are_unexpected_eof() {
        assert!(matches!(
            parse("GET / HTTP/1.1\r\nhost: x\r\n").await,
            Err(HttpsError::UnexpectedEof)
        ));
        assert!(matches!(
            parse("POST / HTTP/1.1\r\nContent-Length: 10\r\n\r\nabc").await,
            Err(HttpsError::UnexpectedEof)
        ));
    }

    #[test]
    fn connection_header_controls_keep_alive() {
        let mk = |version: &str, conn: Option<&str>| Request {
            method: "GET".into(),
            path: "/".into(),
            version: version.into(),
            headers: conn
                .map(|c| HashMap::from([("connection".to_string(), c.to_string())]))
                .unwrap_or_default(),
            body: vec![],
        };

        assert!(!mk("HTTP/1.1", None).wants_close());
        assert!(mk("HTTP/1.1", Some("Close")).wants_close());
        assert!(mk("HTTP/1.0", None).wants_close());
        assert!(!mk("HTTP/1.0", Some("keep-alive")).wants_close());
    }

    #[test]
    fn serialises_responses() {
        let bytes = Response::text(404, "nope").to_bytes(true);
        let text = String::from_utf8(bytes).unwrap();

        assert!(text.starts_with("HTTP/1.1 404 Not Found\r\n"));
        assert!(text.contains("content-length: 4\r\n"));
        assert!(text.contains("connection: close\r\n"));
        assert!(text.ends_with("\r\n\r\nnope"));
    }

    #[tokio::test]
    async fn response_round_trips_through_the_parser() {
        let original = Response::text(200, "hi there").with_header("x-test", "1");
        let wire = original.to_bytes(false);
        let mut reader = &wire[..];
        let parsed = read_response(&mut reader).await.unwrap();

        assert_eq!(parsed.status, 200);
        assert_eq!(parsed.body, b"hi there");
        assert_eq!(parsed.header("X-Test"), Some("1"));
    }

    fn req(method: &str, path: &str, body: &[u8]) -> Request {
        Request {
            method: method.into(),
            path: path.into(),
            version: "HTTP/1.1".into(),
            headers: HashMap::new(),
            body: body.to_vec(),
        }
    }

    #[test]
    fn routes_requests() {
        assert_eq!(route(&req("GET", "/health", b"")).status, 200);
        let echoed = route(&req("POST", "/echo", b"abc"));

        assert_eq!((echoed.status, echoed.body.as_slice()), (200, &b"abc"[..]));
        assert_eq!(route(&req("GET", "/missing", b"")).status, 404);

        let wrong_method = route(&req("DELETE", "/health", b""));

        assert_eq!(wrong_method.status, 405);
        assert_eq!(wrong_method.header("allow"), Some("GET"));
    }

    #[test]
    fn extracts_host_for_server_name() {
        assert_eq!(host_of("example.com:443"), "example.com");
        assert_eq!(host_of("127.0.0.1:8443"), "127.0.0.1");
        assert_eq!(host_of("[::1]:8443"), "::1");
        assert_eq!(host_of("localhost"), "localhost");
    }
}

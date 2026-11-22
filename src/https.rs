//!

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

/// Maximum request size including headers.
pub const MAX_HEAD_BYTES: usize = 16 * 1024;
/// Maximum body size.
pub const MAX_BODY_BYTES: usize = 1024 * 1024;
/// Maximum idle time.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(10);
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
            HttpError::Io(e) => write!(f, "IO error: {}", e),
            HttpError::Malfromed(s) => write!(f, "Malformed request: {}", s),
            HttpError::TooLarge => write!(f, "Size limits exceeded"),
            HttpError::UnexpectedEof => write!(f, "Unexpected EOF"),
        }
    }
}

impl std::error::Error for HttpsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            HttpError::Io(e) => Some(e),
            _ => None,
        }
    }
}

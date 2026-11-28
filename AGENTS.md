# AGENTS.md

Guidance for AI coding agents working on **netprobe**.

## What this project is

`netprobe` is a small asynchronous Rust toolkit for network diagnostics, covering
**HTTPS**, **TCP** and **UDP**. It is both a CLI, a library and a personal,
learning projectfor systems and network programming in Rust:
clarity and correctness matter more than features or cleverness.

The HTTP layer is hand-written on raw streams on purpose (no hyper, axum or
reqwest). Do not replace it with a framework.

## Current Status

The project is built **one vertical slice at a time**.

| Slice | Status |
|-------|--------|
| HTTPS (`src/https.rs`, `src/certs.rs`, `tests/https_server.rs`) | implemented |
| TCP (`src/tcp.rs`): echo server, connect-latency probe | not started |
| UDP (`src/udp.rs`): echo server, ping-style probe | not started |
| Stats (`src/stats.rs`): shared latency summary used by the probes | not started |

Do not scaffold, stub or implement an unstarted slice unless asked. When a
slice lands, add its `pub mod` line to `src/lib.rs` and its subcommands to
`src/main.rs`; no new dependencies are needed for TCP or UDP.

## Layout

```
src/certs.rs    self-signed development certificates (rcgen)
src/https.rs    HTTP/1.1 parsing, router, TLS server and client
src/lib.rs      library root: declares the public modules
src/main.rs     CLI only (clap parsing, printing, exit codes); no protocol logic
tests/          integration tests; each file is its own crate
```

Keep `main.rs` thin. Some logic belongs in the library so tests can reach it.

## Commands

```sh
cargo build
cargo test                        # unit + integration tests
cargo test --lib                  # unit tests only
cargo test --test https_server    # one integration test file
cargo fmt --check
cargo clippy --all-targets -- -D warnings

cargo run -- gen-cert             # writes certs/cert.pem and certs/key.pem
cargo run -- https-serve          # GET /health, POST /echo on 127.0.0.1:8443
cargo run -- https-get 127.0.0.1:8443 /health --ca-cert certs/cert.pem
```

A change is done when `cargo fmt --check`, `cargo clippy --all-targets -- -D
warnings` and `cargo test` all pass with no warnings.

## Conventions

- Rust edition 2024. Prefer the standard library and the existing dependencies;
  ask before adding a crate.
- No `unwrap()` or `expect()` in non-test code, except for a true invariant with
  a message explaining why it cannot fail.
- No `unsafe`.
- Errors are values: return `Result` with a meaningful error type (see
  `HttpsError`); do not print and continue.
- Functions that do I/O are generic over `AsyncRead`/`AsyncWrite`/`AsyncBufRead`
  where practical, so they can be tested with in-memory streams.
- Servers take an already-bound listener or socket. Tests bind to port `0` and
  read the real address back, so they never collide.
- Library code does not `println!`. Output belongs in `main.rs`; probes will
  report results through a callback.
- Doc-comment every public item. Comments explain *why*, not what.

## Testing

- Unit tests live in `#[cfg(test)] mod tests` at the bottom of each source file.
  Integration tests live in `tests/` and use only the public API.
- Tests never depend on files on disk or on the network beyond `127.0.0.1`.
  TLS tests generate certificates in memory with `certs::generate_self_signed`.
- Every new behaviour gets a test, including the failure path (malformed input,
  oversized input, timeouts, untrusted certificates).

## Security invariants (do not weaken)

- **Certificate verification is never optional.** The client always verifies the
  chain and server name. Do not add an "insecure" or "skip verify" option, even
  for development; trust a dev cert with `--ca-cert` instead.
- **Everything is bounded.** Keep the limits in `https.rs` (head size, body
  size, idle timeout, handshake timeout, connection cap) and enforce them
  before allocating or reading further.
- **Reject request-smuggling vectors:** `Transfer-Encoding`, duplicate or
  non-numeric `Content-Length`.
- **Close TLS cleanly.** `handle_connection` shuts down its write half so
  `close_notify` is sent.
- Generated certificates are for local development only.

## Dependency notes

- `rustls` and `tokio-rustls` are used with `default-features = false` and the
  **`ring`** crypto backend. The code calls `rustls::crypto::ring` explicitly;
  do not enable `aws-lc-rs` (it adds build tooling and a second provider).
- `rcgen` is pinned to the **0.13** line; later releases changed the API used in
  `certs.rs`. Check the changelog before bumping.
- `Cargo.lock` is committed (this is a binary). Run `cargo test` after any
  `cargo update`.

## Do not commit

- Refer to `.gitignore`. `certs/` contains a private key and `target/` contains
  the build.

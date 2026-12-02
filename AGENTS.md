# AGENTS.md

Guidance for AI agents working on **netprobe**.

## Project Overview

`netprobe` is a small asynchronous Rust toolkit for network diagnostics, covering
**HTTPS**, **TCP** and **UDP** communication protocols. It is both a CLI, a library
and a personal, learning project for systems and network programming purely in Rust:
clarity and correctness matter more than features or cleverness.

The HTTP layer is hand-written on raw streams on purpose (no hyper, axum or
reqwest). Do not replace it with a framework.

## Layout

```
src/certs.rs                Self-signed development certificates (rcgen)
src/https.rs                HTTP/1.1 parsing, router, TLS server and client
src/lib.rs                  Core library root: declares the public modules
src/main.rs                 CLI only (parsing, printing, exits); no protocol logic
src/stats.rs                Shared latency summary used by the TCP and UDP probes
src/tcp.rs                  TCP echo server and connect-latency probe
src/udp.rs                  UDP echo server and ping-style round-trip probe
tests/                      Integration tests; each file is its own crate
.github/workflows/ci.yml    Continuous integration
```

Keep `src/main.rs` thin. Some logic belongs in the library so tests can reach it.

## Commands

```sh
cargo build
cargo test                              # unit + integration tests
cargo test --lib                        # unit tests only
cargo test --test https                 # one integration test file
cargo test --test tcp                   # tests/tcp.rs
cargo fmt --check
cargo clippy --all-targets -- -D warnings

cargo run -- gen-cert                   # writes certs/cert.pem and certs/key.pem
cargo run -- https-serve                # GET /health, POST /echo on 127.0.0.1:8443
cargo run -- https-get 127.0.0.1:8443 /health --ca-cert certs/cert.pem
cargo run -- tcp-echo                   # TCP echo server
cargo run -- tcp-probe 127.0.0.1:7000 -c 5
cargo run -- udp-echo                   # UDP echo server
cargo run -- udp-ping 127.0.0.1:7001 -c 5
```

When `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` and
`cargo test` all pass with no errors or warnings, the changes are considered done.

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
- Library code does not `println!`. Output belongs in `main.rs`; probes report
  results through a callback.
- Doc-comment every public item. Comments should explain *why*, not what.

## Testing

- Unit tests live in `#[cfg(test)] mod tests` at the bottom of each source file.
  Integration tests live in `tests/` and use only the public API.
- Tests never depend on files on disk or on the network beyond `127.0.0.1`.
  TLS tests generate certificates in memory with `certs::generate_self_signed`.
- Every new behaviour gets a test, including the failure path (malformed input,
  oversized input, timeouts, untrusted certificates).

## Security Invariants

- The following shouldn't be weakened under any circumstance.
- **Certificate verification is never optional.** The client always verifies the
  chain and server name. Do not add an "insecure" or "skip verify" option, even
  for development; trust a dev cert with `--ca-cert` instead.
- **TCP is always TLS**. tcp-echo and tcp-probe have no plaintext option and none
  may be added, not even for debugging. UDP is the only unencrypted protocol.
- **Everything is bounded.** Keep the limits in `https.rs` (head size, body
  size, idle timeout, handshake timeout, connection cap) and enforce them
  before allocating or reading further.
- **Reject request-smuggling vectors:** `Transfer-Encoding`, duplicate or
  non-numeric `Content-Length`.
- **Close TLS cleanly.** `handle_connection` (https) and `echo` (tcp) shuts
  down its write half so `close_notify` is sent.
- Generated certificates are for local development and testing purposes only.
  They must never be used in a production environment.

## Dependency Notes

- `rustls` and `tokio-rustls` are used with `default-features = false` and the
  **`ring`** crypto backend. The code calls `rustls::crypto::ring` explicitly;
  do not enable `aws-lc-rs` (it adds build tooling and a second provider).
- `rcgen` is pinned to the **0.13** line; later releases changed the API used in
  `certs.rs`. Check the changelog before bumping.
- `Cargo.lock` is committed (this is a binary). Run `cargo test` after any
  `cargo update`.

## Ignored Files and Directories

- Refer to `.gitignore`. `certs/` contains a private key and `target/` contains
  the build.

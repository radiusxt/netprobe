# Netprobe

A small asynchronous network toolkit built with Rust demonstrating the three most common networking protocols:
- HTTPS
- TCP
- UDP

This project shows a basic implementation of these protocols purely using Rust with encryption.

## Installation & Setup

### Install Rust & CLI

```sh
xcode-select --install
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
. "$HOME/.cargo/env"
```

### Build Target

```sh
cd netprobe
cargo build
```

### Generate Certificate

Generates a self-signed certificate and private key for HTTPS/TLS.
This writes `certs/cert.pem` and `certs/key.pem` which is valid for `localhost` and `127.0.0.1`.
This only needs to be done once to generate `/certs`.

```sh
cargo run -- gen-cert
```

Optionally, you can specify a hostname and an IP address of your choice by adding `--name`.

```sh
cargo run -- gen-cert --name myhost.local --name 192.168.1.20
```

### Run Tests

This runs through all automated unit and integration tests.

```sh
cargo test
```

## HTTPS

### Running the Server

Runs the server listening on `127.0.0.1:8443` by default.

```sh
cargo run -- https-serve
```

Optionally, you can specify an IP address and port of your choice.

```sh
cargo run -- https-serve --bind 127.0.0.1:9443
```

### Making Requests

In another terminal, use either netprobe's own client with `cargo` or an independent client with `curl`.

```sh
cargo run -- https-get 127.0.0.1:8443 /health --ca-cert certs/cert.pem

curl --cacert certs/cert.pem -X POST --data 'hello tls' https://localhost:8443/echo
```

## TCP

### Running the Server

Runs the server listening on `127.0.0.1:7000` by default. Reads back ever byte a client sends.

```sh
cargo run -- tcp-echo
```

Optionally, you can specify a hostname, IP address, certificate or private key of your choice.

```sh
cargo run -- tcp-echo --bind 127.0.0.1:9000 --cert certs/cert.pem --key certs/key.pem
```

### Connecting to the Server

In another terminal, use either netprobe's own client with `cargo` or an independent TLS client with `openssl`.

```sh
cargo run -- tcp-probe 127.0.0.1:7000 -c 5 --ca-cert certs/cert.pem
```

`openssl` opens an interactive session. Type a line and press Enter and the server echoes it back.

```sh
openssl s_client -connect 127.0.0.1:7000 -servername localhost -CAfile certs/cert.pem -quiet
```

## UDP

### Running the Server

Runs the server listening on `127.0.0.1:7001` by default. It echoes every datagram back to its sender.

```sh
cargo run -- udp-echo
```

Optionally, you can specify an IP address and port of your choice.

```sh
cargo run -- udp-echo --bind 127.0.0.1:9001
```

### Sending Packets

In another terminal, use either netprobe's own ping with `cargo` or an independent client with `nc`.

`udp-ping` sends numbered probe packets and measures the round-trip time of each reply.

```sh
cargo run -- udp-ping 127.0.0.1:7001 -c 5
```

`nc` opens an interactive session. Type a line and press Enter and the server echoes it back.

```sh
nc -u 127.0.0.1 7001
```

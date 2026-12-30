# cooee

A lightweight, low-memory Rust WebSocket, Server-Sent Events (SSE), WebRTC signaling, and async push relay built for stateless backends like PHP, Python, and Ruby.

`cooee` sits behind `dropbear-httpd` or Apache 2.4, holds open client WebSocket and SSE connections in a few megabytes of RAM, authenticates clients with short-lived HMAC-SHA256 tickets, and fans out real-time chat messages, presence events, and WebRTC call signals in under 1 ms.

**Current status:** Pre-1.0 (`v0.1.2`) | **License:** Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE)

[Install](INSTALL.md) | [Benchmarks](BENCHMARKS.md) | [Testing](TESTING.md) | [Security](SECURITY.md) | [Roadmap](TODO.md) | [Changelog](CHANGELOG.md)

---

## Why We Built It

Request/response runtimes like PHP-FPM are great for web apps, but they cannot hold thousands of idle WebSocket connections without eating gigabytes of RAM. We wanted a single tiny Rust binary that handles all long-lived connections while letting our web backend stay 100% stateless:

- **Sub-millisecond zero-copy fan-out:** Backend apps POST a JSON payload to `cooee` over `127.0.0.1` and `cooee` fans out one ref-counted `Utf8Bytes` buffer to every subscribed WebSocket or SSE client (>600k frames/s across 1,000 live sockets in ~26 MiB RSS).
- **Hardware-accelerated constant-time tickets:** Clients authenticate with HMAC-SHA256 tokens verified in constant time (`ring` + `subtle`) with zero heap allocations on the handshake path.
- **WebRTC signaling & lock-free presence:** Tracks online connections per user in 16 cache-line-aligned shards with atomic heartbeat updates, routing `offer`, `answer`, and `ICE` candidate signals over `TCP_NODELAY` sockets.
- **Optional async HTTP/2 FCM push:** Sends mobile push notifications asynchronously with bounded concurrency (`32` streams) and cached RSA signing keys without blocking web requests.
- **Hardened & observable:** Supports TOML v1.1 config (`--config`, `--dump-config`, live `SIGHUP` reload without dropping WebSocket sessions), optional per-IP WebSocket connection caps and GCRA message-rate throttling, loopback Prometheus `/metrics`, and unprivileged Linux Landlock + `W^X` `seccomp-bpf` self-sandboxing.

*(One honest trade-off: `cooee` keeps presence and channel state in memory on a single node rather than clustering via Redis, keeping deployment simple and RAM tiny.)*

---

## Quickstart

### Install via APT (Debian / Ubuntu, `arm64` & `amd64`)

```bash
curl -fsSL https://apt.gtfostudios.com/gtfo-archive-keyring.gpg \
  | sudo tee /usr/share/keyrings/gtfo-archive-keyring.gpg >/dev/null
sudo tee /etc/apt/sources.list.d/gtfo.sources >/dev/null <<'EOF'
Types: deb
URIs: https://apt.gtfostudios.com/
Suites: stable
Components: main
Signed-By: /usr/share/keyrings/gtfo-archive-keyring.gpg
EOF
sudo chmod 0644 /usr/share/keyrings/gtfo-archive-keyring.gpg /etc/apt/sources.list.d/gtfo.sources
sudo apt-get update && sudo apt-get install -y cooee
```

This installs `/usr/bin/cooee` and `cooee.service`. Prebuilt `.deb` and `.rpm` packages are also attached to [GitHub Releases](https://github.com/gtfostudios/cooee/releases). See [INSTALL.md](INSTALL.md) for source builds and reverse-proxy configuration.

---

## Part of the GTFO Lightweight Suite

`cooee` works with any web framework, and pairs naturally with our low-RAM self-hosting tools:
- **[dropbear-httpd](https://github.com/gtfostudios/dropbear-httpd):** Zero-unsafe Rust web server with WebSocket reverse proxying.
- **[walkabout](https://github.com/gtfostudios/walkabout):** Modular PHP 8.3+ web framework (uses `cooee` for the `chat` module).
- **[bunyip-dns](https://github.com/gtfostudios/bunyip-dns)** and **[sinbin](https://github.com/gtfostudios/sinbin):** DNSSEC/adblock and `nftables` intrusion defense.

# Roadmap (`TODO.md`)

## Completed
- Hardware-accelerated zero-alloc HMAC-SHA256 verification (`ring` `SHA-NI` / ARMv8 `SHA2` + `subtle` constant-time compare).
- Zero-copy `Utf8Bytes` WebSocket fan-out, single-task `tokio::select!` WS sessions, and 16-shard cache-line-aligned channel/presence state.
- Configurable per-IP WebSocket connection limits and 16-shard GCRA message-rate throttling (`[limits]` in TOML v1.1 or env vars).
- Live `SIGHUP` (`systemctl reload cooee`) configuration reload for rate-limit thresholds, proxy trust, and `/metrics` without dropping active WebSocket sessions.
- Loopback-restricted Prometheus `/metrics` endpoint with lock-free power-of-2 `/broadcast` latency histograms.
- Unprivileged Linux Landlock (ABI v1 to v7) + `W^X` `seccomp-bpf` self-sandboxing (`--no-sandbox` / `COOEE_SANDBOX`).
- Static `musl` release builds for `linux-x86_64`, `linux-aarch64` (Raspberry Pi), and `linux-armv7` via GitHub Actions.

## Planned
- Generic client surface tags in `/internal/presence/{user_id}` alongside the existing `web_online` and `android_online` compatibility fields.
- Optional native `io_uring` / `epoll` batch benchmarking once Tokio's `io_uring` backend stabilizes for production sockets.

## Out of Scope
- Multi-node Redis or Raft clustering (keeping `cooee` single-node keeps RAM under 30 MiB for 1,000 live sockets and avoids external broker dependencies).

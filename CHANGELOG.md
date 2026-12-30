# Changelog

## v0.1.2 (2026-12-30)

### Added
- Generic client surface tags (`web`, `android`, `ios`, `desktop`, `cli`, and sanitized custom `[a-z0-9_-]` tags up to 24 chars) exposed via the additive `surfaces` map in `GET /internal/presence/{user_id}` alongside existing `web_online` and `android_online` fields.
- Reproducible 1,000-client WebSocket fan-out and presence contention benchmark harness in `examples/bench.rs`.

### Changed
- Tuned single-task WebSocket burst coalescing from `16` frames / `4 KiB` write buffer to `32` frames / `8 KiB` after empirical sweep (`659k` to `671k frames/s` and tighter WS `ping` P99 at `1.85` to `2.01 ms` with zero idle RSS increase).

## v0.1.1 (2026-12-30)

### Added
- TOML v1.1 configuration (`--config`, `--dump-config`, `--version`) with native `COOEE_*` environment variables and backward-compatible `REALTIME_*` / `APP_KEY` fallbacks.
- Live `SIGHUP` (`systemctl reload cooee`) configuration reload for per-IP connection limits, GCRA message rate/burst thresholds, proxy header trust, and `/metrics` toggle without dropping active WebSocket sessions.
- Loopback/auth-gated Prometheus `GET /metrics` endpoint with a lock-free power-of-2 `/broadcast` latency histogram (`cooee_broadcast_duration_microseconds`) and reload counters.
- Unprivileged Linux Landlock (ABI v1 to v7) + `W^X` `seccomp-bpf` self-sandboxing quarantined in `crates/cooee-sandbox` (`--no-sandbox` / `COOEE_SANDBOX`).
- Optional 16-shard per-IP WebSocket connection cap and GCRA message-rate limiter with IPv4-mapped IPv6 (`::ffff:`) normalization.
- GitHub Actions CI and static `musl` release workflows (`linux-x86_64`, `linux-aarch64`, `linux-armv7`) plus `.deb`/`.rpm` packaging.

### Changed
- Upgraded `axum 0.7` to `0.8` for ref-counted zero-copy `Utf8Bytes` WebSocket fan-out, tightened per-socket WS buffers to 4 KiB, and collapsed each WebSocket session into one `tokio::select!` task with burst-coalesced `feed()` + `flush()`.
- Replaced global locks with 16 cache-line-aligned shards (`Aligned64`) for channels and `user_id`-indexed presence, plus lock-free atomic `"ping"` / `"presence"` updates.
- Switched HMAC-SHA256 verification to precomputed `ring::hmac::Key` (`SHA-NI` / ARMv8 `SHA2`) + `subtle::ConstantTimeEq`, and removed the unused vendored `cooee-sec` crate.
- Added kernel TCP socket tuning (`TCP_NODELAY`, `TCP_KEEPALIVE`, Linux `TCP_USER_TIMEOUT`) and bounded async FCM HTTP/2 concurrency (`32` streams) with mtime-cached RSA key parsing.
- Exposed `version`, `git_sha`, `config_reloads`, and sandbox status in `GET /health`.

### Benchmarks
- 1,000-client loopback soak on Linux 6.18 (`x86_64`): active RSS dropped 20.2% (`32.64` to `26.06 MiB`), 1,000-WS connect time improved 69.5x (`2,342 ms` to `33.7 ms`), 100k-frame fan-out rose 20.2% to `630,514 frames/s`, presence `GET` P99 dropped 7.5x (`7,071` to `942 us`), and WS `ping` P99 dropped 14.8x (`22,973` to `1,549 us`).

## v0.1.0 (2026-12-26)
- Initial standalone public release as `cooee` (dual-licensed MIT or Apache-2.0).
- WebSocket + SSE fan-out, HMAC-SHA256 ticket verification, presence tracking, WebRTC signaling support, and optional async HTTP/2 FCM push delivery.

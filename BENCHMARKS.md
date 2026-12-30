# `cooee` Benchmarks

`cooee` is compiled with `opt-level = 3`, `lto = "thin"` (`[profile.release-dist]` uses `lto = "fat"`), `codegen-units = 1`, `panic = "abort"`, `strip = true`, and `rustls-tls` backed by `ring` (zero OpenSSL dependency, zero `-C target-cpu=native` flags so distributed binaries run without `SIGILL` on baseline `x86_64` and `aarch64` silicon).

## 1,000-Client Fan-Out & Presence Contention (Before vs. After Hardware & Architecture Pass)

Measured on Linux 6.18 (`x86_64`, Intel Core i9-14900K, `rustc 1.93.1`) over loopback (`127.0.0.1`) with 1,000 concurrent authenticated WebSocket clients subscribed to `user_<id>` + `global`, 100 global broadcasts of a ~1 KiB JSON payload (100,000 delivered frames), and 2,000 concurrent `GET /internal/presence/{user_id}` queries running alongside 4,000 WebSocket `"ping"` heartbeats.

| Metric | Previous (`axum 0.7`, global `RwLock`, multi-task WS) | Current (`axum 0.8`, sharded/lock-free, single-task WS + Landlock) | Change |
| :--- | :---: | :---: | :---: |
| **Idle RSS / OS Threads** | `6.29 MiB` / `33` | **`6.18 MiB`** / **`9`** | `-73%` threads |
| **1,000 WS Connect Time** | `2,342.0 ms` | **`33.7 ms`** | **69.5x faster** |
| **1,000 WS Active RSS** | `32.64 MiB` | **`26.06 MiB`** | **-20.2% RAM** |
| **Peak RSS (1,000 WS + Load)** | `36.79 MiB` | **`28.67 MiB`** | **-22.1% RAM** |
| **100k-Frame Fan-Out Throughput** | `524,638 frames/s` (`190.6 ms`) | **`630,514 frames/s` (`158.6 ms`)** | **+20.2%** (with 4x fewer workers) |
| **Presence `GET` P99** | `7,071 us` | **`942 us`** | **7.5x faster** |
| **WS `ping` P50 / P95 / P99** | `5,941 / 22,372 / 22,973 us` | **`694 / 1,384 / 1,549 us`** | **8.6x to 16.2x faster** |
| **Stripped Binary Size** | `4.25 MiB` (`opt-level = "s"`) | `5.08 MiB` (`opt-level = 3`, `panic = "abort"`) | `+0.83 MiB` |

*(One honest trade-off: switching from `opt-level = "s"` to `opt-level = 3` and adding TOML v1.1 config parsing + Landlock/seccomp confinement increases stripped binary size on disk by ~0.8 MiB, while cutting active RSS by 20% to 22% under 1,000 live sockets.)*

## Key Optimizations Applied

- **Zero-copy WebSocket fan-out:** `/broadcast` splices `serde_json::value::RawValue` into one ref-counted `Utf8Bytes` buffer, avoiding DOM trees and per-subscriber copies.
- **Single-task WebSocket sessions:** Each connection runs in one `tokio::select!` loop with burst-coalesced `feed()` + `flush()` (up to 16 frames per syscall) and tight 4 KiB per-socket read/write buffers instead of tungstenite's 128 KiB default.
- **16-shard cache-line-aligned state:** Channels, `user_id`-indexed presence, per-IP connection caps, and GCRA message rate limiters use 64-byte-padded shards; presence `"ping"` updates use a single packed `AtomicU64` with zero locks.
- **Hardware-accelerated auth & tuned sockets:** Precomputed `ring::hmac::Key` uses `SHA-NI` / ARMv8 `SHA2` with stack-allocated hex verification, and every accepted socket enables `TCP_NODELAY`, `TCP_KEEPALIVE`, and Linux `TCP_USER_TIMEOUT`.

# `cooee` Benchmarks

`cooee` is compiled with `opt-level = "s"`, `lto = "thin"`, `strip = true`, and `rustls-tls` (no OpenSSL dependency).

- **Idle memory:** ~6 to 10 MiB RSS inside a `MemoryMax=128M` systemd cgroup.
- **Publish-to-WebSocket fan-out:** <1 ms over loopback (`127.0.0.1`).
- **Build footprint:** Single standalone binary, zero external database or Redis required.

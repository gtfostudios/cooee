# Testing `cooee`

```bash
cargo test --release
cargo build --release
```

After starting `cooee`, verify health on loopback (default port `8088`):

```bash
curl -fsS http://127.0.0.1:8088/health
```

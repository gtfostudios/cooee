# Testing `cooee`

```bash
cargo test --release
cargo build --release
```

After starting `cooee`, verify health on loopback:

```bash
curl -fsS http://127.0.0.1:8085/health
```

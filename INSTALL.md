# Installing `cooee`

## Build & Install

```bash
cargo build --release
sudo install -m 0755 target/release/cooee /usr/local/bin/cooee
sudo useradd --system --no-create-home --shell /usr/sbin/nologin cooee
sudo install -d -o cooee -g cooee -m 0750 /etc/cooee
sudo cp deploy/cooee.service /etc/systemd/system/cooee.service
sudo systemctl daemon-reload
sudo systemctl enable --now cooee.service
```

## Reverse Proxy Configuration (`dropbear-httpd` or Apache 2.4)

Proxy `/ws` and `/events` to `cooee` on loopback while keeping the internal publish endpoint strictly on `127.0.0.1`:

```apache
ProxyPass /ws ws://127.0.0.1:8085/ws
ProxyPassReverse /ws ws://127.0.0.1:8085/ws
```

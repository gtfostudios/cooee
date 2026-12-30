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

## Configuration

Configure `cooee` via `/etc/cooee/cooee.toml` (TOML v1.1) or environment variables in `/etc/cooee/cooee.env`. Primary variables use the `COOEE_*` prefix (`COOEE_HOST`, `COOEE_PORT`, `COOEE_APP_KEY`, `COOEE_WORKERS`, `COOEE_SANDBOX`, `COOEE_METRICS`, `COOEE_MAX_WS_PER_IP`, `COOEE_WS_MSG_RATE`, `COOEE_WS_MSG_BURST`, `COOEE_TRUST_PROXY`, `COOEE_FCM_SERVICE_ACCOUNT_PATH`). Legacy `REALTIME_*` and `APP_KEY` variables are still accepted as fallbacks.

Default listen address is `127.0.0.1:8088`. Run `cooee --dump-config` to inspect the resolved settings with secrets redacted, or `cooee --version` to print the build version and git revision.

To reload rate-limit thresholds (`[limits]`), proxy header trust, or `metrics_enabled` from `/etc/cooee/cooee.toml` without dropping active WebSocket sessions:

```bash
sudo systemctl reload cooee.service
```

Prebuilt static `musl` tarballs (`linux-x86_64`, `linux-aarch64`, `linux-armv7`) plus `.deb` and `.rpm` packages are attached to [GitHub Releases](https://github.com/gtfostudios/cooee/releases).

## Reverse Proxy Configuration (`dropbear-httpd` or Apache 2.4)

Proxy `/ws` and `/sse` to `cooee` on loopback while keeping `/broadcast`, `/push/fcm`, `/internal/presence/*`, and `/metrics` strictly on `127.0.0.1`:

```apache
ProxyPass /ws ws://127.0.0.1:8088/ws
ProxyPassReverse /ws ws://127.0.0.1:8088/ws
ProxyPass /sse http://127.0.0.1:8088/sse
ProxyPassReverse /sse http://127.0.0.1:8088/sse
```

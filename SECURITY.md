# Security Policy

## Reporting a Vulnerability

Please report security issues privately through GitHub Security Advisories on this repository.

## Security Posture

- **Constant-time verification:** HMAC tickets and internal publish keys are verified in constant time via `cooee-sec`.
- **Loopback publish isolation:** Bind `cooee` to `127.0.0.1` and expose only `/ws` and `/events` through your reverse proxy.
- **No default secrets:** Configure a unique 256-bit secret key in `/etc/cooee/cooee.env` (`0640`).
- **Rootless execution:** Runs as unprivileged user `cooee` with `NoNewPrivileges=yes`, `ProtectSystem=strict`, and `MemoryMax=128M`.

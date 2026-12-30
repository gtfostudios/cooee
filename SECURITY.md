# Security Policy

## Reporting a Vulnerability

Please report security issues privately through GitHub Security Advisories on this repository.

## Security Posture

- **Memory safety:** The `cooee` server crate enforces `#![forbid(unsafe_code)]`; Linux kernel sandbox syscalls are quarantined inside the leaf `cooee-sandbox` crate.
- **Unprivileged kernel self-sandbox:** On Linux 5.13+ / 6.7+, `cooee` seals itself after binding its listener using `PR_SET_NO_NEW_PRIVS`, Landlock (ABI v1 to v7 filesystem read-only allowlist covering the config directory for live `SIGHUP` reloads and the FCM service account, `TCP bind` denied, outbound `TCP connect` restricted to port 443 for Google OAuth/FCM), and `W^X` `seccomp-bpf` (blocking `PROT_EXEC`, `execve`, `ptrace`, `bpf`, and `userfaultfd`). Degrades cleanly on older kernels or non-Linux hosts (`sandbox = "auto"`), with `strict` and `off` (`--no-sandbox`) modes.
- **Constant-time verification:** HMAC-SHA256 tickets and internal publish keys are verified in constant time via `subtle::ConstantTimeEq`.
- **Per-IP abuse protection:** Optional 16-shard per-IP WebSocket connection caps and GCRA message-rate throttling normalize IPv4-mapped IPv6 (`::ffff:`) addresses and bound tracked keys against memory-exhaustion floods.
- **Loopback publish & metrics isolation:** Bind `cooee` to `127.0.0.1` and expose only `/ws` and `/sse` through your reverse proxy. `/metrics` requires either a loopback peer or a valid `COOEE_APP_KEY` / `APP_KEY` header.
- **No default secrets:** Configure a unique 256-bit secret key via systemd `CREDENTIALS_DIRECTORY/app_key`, `COOEE_APP_KEY` (`APP_KEY` alias), or a non-world-readable `server.app_key_file` (`0600`/`0640`).
- **Rootless execution:** Runs as unprivileged user `cooee` with `NoNewPrivileges=true`, `ProtectSystem=strict`, and `MemoryMax=128M`.

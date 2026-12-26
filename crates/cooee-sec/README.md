# `gtfo-sec` — Public-Safe Defensive Security, Hashing & Auth Primitives (`rlib` + `cli`)

> `#![forbid(unsafe_code)]`, zero host-specific literals, feature-gated (`ct`, `path`, `fs`, `redact`, `hash`, `auth`, `token`, `cli`).

## Primitives
- **`ct` (`subtle`)**: `ct_eq`, `ct_eq_str`, `ct_eq_fixed` — compiler-barrier constant-time equality for API tokens, bearer headers, and signatures.
- **`hash` (`md-5`, `sha1`, `sha2`)**: `md5_bytes`/`md5_hex`, `sha1_bytes`/`sha1_hex`, `sha256_bytes`/`sha256_hex`, pure RFC 2104 `hmac_sha256`/`hmac_sha256_hex`, `hex_lower`, `HashAlgorithm`.
- **`auth` (`ct` + `hash` + `base64`)**: Constant-time Apache `.htpasswd` (`$apr1$`, `{SHA}`, `{SHA256}`), RFC 7616 Digest (`MD5`/`SHA-256` `HA1`/response, bounded header parser), and `SignedNonceGuard` (HMAC-SHA256 nonces + bounded anti-replay tracker).
- **`token` (`base64`)**: `UniqueIdGenerator` (27-char base64url correlation IDs), `fill_entropy_bytes`, `random_bytes_32`, `random_token_b64url`.
- **`path`**: `normalize_lex_path`, `validate_relative_path` (POSIX + Windows ADS/DOS/traversal guard), `ensure_confined_path` (canonical root-jail check for web docroots, `X-Sendfile`, and archives).
- **`fs`**: `atomic_write_file` (`O_CREAT|O_EXCL` temp file + `fsync` + `chmod` + atomic `rename`).
- **`redact`**: `redact_secrets` (Bearer/key=value/AKIA/ghp/PEM redactor) and `contains_bidi_or_zw_attack` (Trojan-Source bidi & zero-width detector).
- **`cli`** *(optional zero-dep binary `gtfo-sec`)*: `hash`, `hmac-sha256`, `htpasswd`, `htdigest`, `token`, `unique-id`, `check-path`, `redact`.

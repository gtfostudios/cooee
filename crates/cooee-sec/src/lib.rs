//! `gtfo-sec` — Public-safe, `#![forbid(unsafe_code)]` defensive security, hashing, auth & filesystem primitives.
//!
//! Zero host-specific constants, zero private paths, zero network dependencies.
//! Feature-gated (`ct`, `path`, `fs`, `redact`, `hash`, `auth`, `token`, `cli`) so callers compile only what they use.

#![forbid(unsafe_code)]

#[cfg(feature = "auth")]
pub mod auth;
#[cfg(feature = "ct")]
pub mod ct;
#[cfg(feature = "auth")]
mod des_crypt;
#[cfg(feature = "fs")]
pub mod fs;
#[cfg(feature = "hash")]
pub mod hash;
#[cfg(feature = "path")]
pub mod path;
#[cfg(feature = "redact")]
pub mod redact;
#[cfg(feature = "token")]
pub mod token;

#[cfg(feature = "auth")]
pub use auth::{
    compute_apr1_md5, compute_digest_qop_auth_response, compute_htdigest_ha1, hash_htpasswd_sha1,
    hash_htpasswd_sha256, parse_digest_auth_header, verify_htpasswd_hash, DigestAlgorithm,
    DigestCredentials, SignedNonceGuard,
};
#[cfg(feature = "ct")]
pub use ct::{ct_eq, ct_eq_fixed, ct_eq_str};
#[cfg(feature = "fs")]
pub use fs::atomic_write_file;
#[cfg(feature = "hash")]
pub use hash::{
    hex_lower, hmac_sha256, hmac_sha256_hex, md5_bytes, md5_hex, sha1_bytes, sha1_hex,
    sha256_bytes, sha256_hex, HashAlgorithm,
};
#[cfg(feature = "path")]
pub use path::{ensure_confined_path, normalize_lex_path, validate_relative_path, PathError};
#[cfg(feature = "redact")]
pub use redact::{contains_bidi_or_zw_attack, redact_secrets};
#[cfg(feature = "token")]
pub use token::{fill_entropy_bytes, random_bytes_32, random_token_b64url, UniqueIdGenerator};

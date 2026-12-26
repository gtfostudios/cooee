//! Public-safe, zero-dependency CLI frontend for `gtfo-sec` (`--features cli`).
//!
//! Subcommands:
//! - `gtfo-sec hash <md5|sha1|sha256> [<file> | --text <str>]`
//! - `gtfo-sec hmac-sha256 <key> [<file> | --text <str>]`
//! - `gtfo-sec htpasswd <hash|verify> ...`
//! - `gtfo-sec htdigest <md5|sha256> <user> <realm> <password>`
//! - `gtfo-sec token [bytes]`
//! - `gtfo-sec unique-id`
//! - `gtfo-sec check-path <root> <candidate>`
//! - `gtfo-sec redact` (reads stdin)

#![forbid(unsafe_code)]

use std::io::{self, Read};
use std::path::Path;
use std::process::ExitCode;

use gtfo_sec::auth::{
    compute_apr1_md5, compute_htdigest_ha1, hash_htpasswd_sha1, hash_htpasswd_sha256,
    verify_htpasswd_hash, DigestAlgorithm,
};
use gtfo_sec::hash::{hmac_sha256_hex, HashAlgorithm};
use gtfo_sec::path::ensure_confined_path;
use gtfo_sec::redact::redact_secrets;
use gtfo_sec::token::{fill_entropy_bytes, random_token_b64url, UniqueIdGenerator};

fn read_input(args: &[String]) -> Result<Vec<u8>, String> {
    if args.is_empty() || args[0] == "-" {
        let mut buf = Vec::new();
        io::stdin()
            .read_to_end(&mut buf)
            .map_err(|e| format!("stdin read failed: {e}"))?;
        return Ok(buf);
    }
    if args[0] == "--text" {
        let txt = args
            .get(1)
            .ok_or_else(|| "--text requires an argument".to_string())?;
        return Ok(txt.as_bytes().to_vec());
    }
    std::fs::read(&args[0]).map_err(|e| format!("failed reading '{}': {e}", args[0]))
}

fn print_usage() {
    eprintln!(
        "gtfo-sec {}\n\
         Usage:\n\
         \x20 gtfo-sec hash <md5|sha1|sha256> [<file> | - | --text <str>]\n\
         \x20 gtfo-sec hmac-sha256 <key> [<file> | - | --text <str>]\n\
         \x20 gtfo-sec htpasswd hash <apr1|sha256|sha1> <password> [salt]\n\
         \x20 gtfo-sec htpasswd verify <password> <stored-hash>\n\
         \x20 gtfo-sec htdigest <md5|sha256> <user> <realm> <password>\n\
         \x20 gtfo-sec token [bytes]\n\
         \x20 gtfo-sec unique-id\n\
         \x20 gtfo-sec check-path <root> <candidate>\n\
         \x20 gtfo-sec redact < input",
        env!("CARGO_PKG_VERSION")
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        print_usage();
        return ExitCode::from(2);
    };

    match cmd {
        "-h" | "--help" | "help" => {
            print_usage();
            ExitCode::SUCCESS
        }
        "-V" | "--version" => {
            println!("gtfo-sec {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        "hash" => {
            let Some(alg) = args.get(1).and_then(|s| HashAlgorithm::from_name(s)) else {
                eprintln!("error: expected algorithm md5|sha1|sha256");
                return ExitCode::from(2);
            };
            match read_input(&args[2..]) {
                Ok(bytes) => {
                    println!("{}", alg.hash_hex(&bytes));
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "hmac-sha256" => {
            let Some(key) = args.get(1) else {
                eprintln!("error: hmac-sha256 requires <key>");
                return ExitCode::from(2);
            };
            match read_input(&args[2..]) {
                Ok(bytes) => {
                    println!("{}", hmac_sha256_hex(key.as_bytes(), &bytes));
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "htpasswd" => match args.get(1).map(String::as_str) {
            Some("hash") => {
                let Some(scheme) = args.get(2).map(String::as_str) else {
                    eprintln!("error: htpasswd hash requires <apr1|sha256|sha1> <password>");
                    return ExitCode::from(2);
                };
                let Some(pass) = args.get(3) else {
                    eprintln!("error: htpasswd hash requires <password>");
                    return ExitCode::from(2);
                };
                match scheme.to_ascii_lowercase().as_str() {
                    "apr1" => {
                        let salt = if let Some(s) = args.get(4) {
                            s.clone()
                        } else {
                            const ALPHA: &[u8] =
                                b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
                            let mut rnd = [0u8; 8];
                            fill_entropy_bytes(&mut rnd);
                            rnd.iter()
                                .map(|b| ALPHA[(*b as usize) % ALPHA.len()] as char)
                                .collect()
                        };
                        println!("{}", compute_apr1_md5(pass.as_bytes(), salt.as_bytes()));
                        ExitCode::SUCCESS
                    }
                    "sha256" => {
                        println!("{}", hash_htpasswd_sha256(pass));
                        ExitCode::SUCCESS
                    }
                    "sha1" | "sha" => {
                        println!("{}", hash_htpasswd_sha1(pass));
                        ExitCode::SUCCESS
                    }
                    _ => {
                        eprintln!("error: unknown scheme '{scheme}' (use apr1|sha256|sha1)");
                        ExitCode::from(2)
                    }
                }
            }
            Some("verify") => {
                let (Some(pass), Some(stored)) = (args.get(2), args.get(3)) else {
                    eprintln!("error: htpasswd verify requires <password> <stored-hash>");
                    return ExitCode::from(2);
                };
                if verify_htpasswd_hash(pass, stored) {
                    println!("OK");
                    ExitCode::SUCCESS
                } else {
                    println!("MISMATCH");
                    ExitCode::FAILURE
                }
            }
            _ => {
                eprintln!("error: htpasswd expects 'hash' or 'verify'");
                ExitCode::from(2)
            }
        },
        "htdigest" => {
            let (Some(alg_s), Some(user), Some(realm), Some(pass)) =
                (args.get(1), args.get(2), args.get(3), args.get(4))
            else {
                eprintln!("error: htdigest requires <md5|sha256> <user> <realm> <password>");
                return ExitCode::from(2);
            };
            let Some(alg) = DigestAlgorithm::from_directive(alg_s) else {
                eprintln!("error: expected md5 or sha256");
                return ExitCode::from(2);
            };
            let ha1 = compute_htdigest_ha1(user, realm, pass, alg);
            println!("{user}:{realm}:{ha1}");
            ExitCode::SUCCESS
        }
        "token" => {
            let n = args
                .get(1)
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(24);
            println!("{}", random_token_b64url(n));
            ExitCode::SUCCESS
        }
        "unique-id" => {
            let gen = UniqueIdGenerator::new();
            println!("{}", gen.next_id(0));
            ExitCode::SUCCESS
        }
        "check-path" => {
            let (Some(root), Some(cand)) = (args.get(1), args.get(2)) else {
                eprintln!("error: check-path requires <root> <candidate>");
                return ExitCode::from(2);
            };
            match ensure_confined_path(Path::new(root), Path::new(cand)) {
                Ok(p) => {
                    println!("{}", p.display());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("DENIED: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "redact" => {
            let mut input = String::new();
            if let Err(e) = io::stdin().read_to_string(&mut input) {
                eprintln!("error: stdin read failed: {e}");
                return ExitCode::FAILURE;
            }
            print!("{}", redact_secrets(&input));
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("error: unknown subcommand '{cmd}'");
            print_usage();
            ExitCode::from(2)
        }
    }
}

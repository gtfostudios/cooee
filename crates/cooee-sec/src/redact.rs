//! Log credential redaction and Unicode Trojan-Source / zero-width injection detection.

use std::sync::OnceLock;

use regex::Regex;

fn secret_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(authorization:\s*bearer\s+\S+|(?:password|passwd|token|secret|api_key|cf_token)\s*[=:]\s*\S+|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9_-]{20,}|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----)",
        )
        .unwrap_or_else(|e| panic!("built-in secret regex failed: {e}"))
    })
}

/// Replaces bearer tokens, key=value credentials, AWS/GitHub/API keys, and PEM headers with `[REDACTED]`.
pub fn redact_secrets(text: &str) -> String {
    secret_regex().replace_all(text, "[REDACTED]").into_owned()
}

/// Returns `true` if `text` contains Unicode Trojan-Source bidirectional override characters
/// (`U+202A..=U+202E`, `U+2066..=U+2069`) or suspicious zero-width character bursts (`>= 4`).
pub fn contains_bidi_or_zw_attack(text: &str) -> bool {
    let mut zw_count = 0usize;
    for ch in text.chars() {
        if matches!(ch, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}') {
            return true;
        }
        if matches!(ch, '\u{200B}'..='\u{200D}' | '\u{FEFF}') {
            zw_count += 1;
            if zw_count >= 4 {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_tokens_and_detects_bidi_attacks() {
        let line = "Authorization: Bearer super_secret_jwt_123 api_key=abc999";
        let clean = redact_secrets(line);
        assert!(!clean.contains("super_secret_jwt_123"));
        assert!(!clean.contains("abc999"));
        assert!(clean.contains("[REDACTED]"));

        assert!(!contains_bidi_or_zw_attack("normal utf-8 text — ok"));
        assert!(contains_bidi_or_zw_attack("safe\u{202E}txt.exe"));
        assert!(contains_bidi_or_zw_attack(
            "a\u{200B}\u{200B}\u{200B}\u{200B}b"
        ));
    }
}

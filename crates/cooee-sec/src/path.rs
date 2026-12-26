//! Cross-platform lexical path normalization, hostile-entry validation, and root confinement.

use std::fmt;
use std::path::{Component, Path, PathBuf};

const WINDOWS_RESERVED: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$", "CONFIG$", "COM0", "COM1", "COM2",
    "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9", "LPT0", "LPT1", "LPT2", "LPT3", "LPT4",
    "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Error returned when a path fails lexical or filesystem confinement checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathError {
    Empty,
    UnsafeSegment { path: String, reason: &'static str },
    EscapesRoot { root: PathBuf, candidate: PathBuf },
    Io { path: PathBuf, detail: String },
}

impl fmt::Display for PathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "empty path rejected"),
            Self::UnsafeSegment { path, reason } => {
                write!(f, "unsafe path rejected ({reason}): {path}")
            }
            Self::EscapesRoot { root, candidate } => {
                write!(
                    f,
                    "path {} escapes allowed root {}",
                    candidate.display(),
                    root.display()
                )
            }
            Self::Io { path, detail } => {
                write!(f, "failed canonicalizing {}: {detail}", path.display())
            }
        }
    }
}

impl std::error::Error for PathError {}

/// Pure lexical path normalization matching POSIX `normpath` (does not touch the filesystem).
pub fn normalize_lex_path(raw: &str) -> PathBuf {
    let mut stack: Vec<std::ffi::OsString> = Vec::new();
    let is_abs = raw.starts_with('/');
    for comp in Path::new(raw).components() {
        match comp {
            Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
            Component::ParentDir => {
                if !stack.is_empty() {
                    stack.pop();
                } else if !is_abs {
                    stack.push(std::ffi::OsString::from(".."));
                }
            }
            Component::Normal(seg) => stack.push(seg.to_os_string()),
        }
    }
    let mut out = PathBuf::new();
    if is_abs {
        out.push("/");
    }
    for seg in stack {
        out.push(seg);
    }
    if out.as_os_str().is_empty() {
        out.push(".");
    }
    out
}

/// Validates a relative path across both POSIX and Windows rules (archive entries, uploads, URI tails).
///
/// Rejects NUL bytes, leading `/` or `\`, `..`, Windows drive/verbatim prefixes, Alternate Data
/// Streams (`:`), trailing dots/spaces, control chars, and DOS reserved device names.
pub fn validate_relative_path(raw: &str) -> Result<PathBuf, PathError> {
    if raw.is_empty() {
        return Err(PathError::Empty);
    }
    if raw.contains('\0') {
        return Err(PathError::UnsafeSegment {
            path: raw.to_string(),
            reason: "contains NUL byte",
        });
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(PathError::UnsafeSegment {
            path: raw.to_string(),
            reason: "absolute path",
        });
    }
    if raw.starts_with("\\\\") || raw.contains("::") {
        return Err(PathError::UnsafeSegment {
            path: raw.to_string(),
            reason: "UNC or verbatim prefix",
        });
    }

    let mut clean = PathBuf::new();
    for seg in raw.split(['/', '\\']) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(PathError::UnsafeSegment {
                path: raw.to_string(),
                reason: "parent directory traversal",
            });
        }
        if seg.contains(':') {
            return Err(PathError::UnsafeSegment {
                path: raw.to_string(),
                reason: "colon / Windows drive or ADS",
            });
        }
        if seg.ends_with(' ') || seg.ends_with('.') {
            return Err(PathError::UnsafeSegment {
                path: raw.to_string(),
                reason: "trailing space or dot",
            });
        }
        if seg.bytes().any(|b| b < 0x20 || b == 0x7F) {
            return Err(PathError::UnsafeSegment {
                path: raw.to_string(),
                reason: "control character",
            });
        }
        let stem = seg.split('.').next().unwrap_or(seg).to_ascii_uppercase();
        if WINDOWS_RESERVED.contains(&stem.as_str()) {
            return Err(PathError::UnsafeSegment {
                path: raw.to_string(),
                reason: "Windows reserved device name",
            });
        }
        clean.push(seg);
    }

    if clean.as_os_str().is_empty() {
        return Err(PathError::Empty);
    }
    Ok(clean)
}

/// Canonicalizes `root` and `candidate` on disk and asserts `candidate` resides inside `root`.
///
/// Suitable for static web docroot resolution, `X-Sendfile` allowlist verification, and
/// archive extraction destination jails.
pub fn ensure_confined_path(root: &Path, candidate: &Path) -> Result<PathBuf, PathError> {
    let canon_root = std::fs::canonicalize(root).map_err(|e| PathError::Io {
        path: root.to_path_buf(),
        detail: e.to_string(),
    })?;
    let canon_cand = std::fs::canonicalize(candidate).map_err(|e| PathError::Io {
        path: candidate.to_path_buf(),
        detail: e.to_string(),
    })?;
    if !canon_cand.starts_with(&canon_root) {
        return Err(PathError::EscapesRoot {
            root: canon_root,
            candidate: canon_cand,
        });
    }
    Ok(canon_cand)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_relative_path_blocks_hostile_vectors() {
        assert_eq!(
            validate_relative_path("assets/js/app.min.js").unwrap(),
            PathBuf::from("assets/js/app.min.js")
        );
        for bad in [
            "",
            "/etc/passwd",
            "\\windows\\system32",
            "../secret.env",
            "a/../../b",
            "C:foo.txt",
            "foo.txt:Zone.Identifier",
            "dir/CON.txt",
            "dir/nul",
            "trailing.",
            "trailing ",
            "bad\0byte",
            "bad\x07bell",
        ] {
            assert!(
                validate_relative_path(bad).is_err(),
                "expected rejection for '{bad}'"
            );
        }
    }

    #[test]
    fn normalize_lex_path_collapses_segments() {
        assert_eq!(
            normalize_lex_path("/srv/web/../app/./static//index.html"),
            PathBuf::from("/srv/app/static/index.html")
        );
        assert_eq!(normalize_lex_path("/../../../etc"), PathBuf::from("/etc"));
        assert_eq!(normalize_lex_path("a/b/../c"), PathBuf::from("a/c"));
    }

    #[test]
    fn ensure_confined_path_enforces_root_jail() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let inside_file = dir.path().join("ok.txt");
        let outside_file = outside.path().join("nope.txt");
        std::fs::write(&inside_file, b"ok").unwrap();
        std::fs::write(&outside_file, b"nope").unwrap();

        assert!(ensure_confined_path(dir.path(), &inside_file).is_ok());
        assert!(matches!(
            ensure_confined_path(dir.path(), &outside_file),
            Err(PathError::EscapesRoot { .. })
        ));
    }
}

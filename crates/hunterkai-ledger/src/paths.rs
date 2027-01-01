//! Where state lives, and the names used inside it.
//!
//! The state directory is outside the scanned tree, per user:
//!
//! | Platform | Default |
//! |---|---|
//! | Windows | `%LOCALAPPDATA%\hunterkai\state` |
//! | macOS | `~/Library/Application Support/hunterkai/state` |
//! | Linux and other Unix | `$XDG_STATE_HOME/hunterkai`, else `~/.local/state/hunterkai` |
//!
//! [`STATE_DIR_ENV`] overrides the default (tests, CI caches). Only absolute values are used.
//!
//! A repository's state sits under `repos/<repository id>/`, where the id is a hash of the
//! canonical root path ([`RepoId`]). Scan ids and state file names are single, safe path
//! components ([`ScanId`], [`check_name`]).

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use crate::error::{LedgerError, io};

/// Environment variable that overrides the state directory (absolute paths only).
pub const STATE_DIR_ENV: &str = "HUNTERKAI_STATE_DIR";

/// Platform conventions for the default state directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Platform {
    Windows,
    MacOs,
    /// Linux and other Unix systems (XDG base directories).
    Unix,
}

impl Platform {
    /// The platform this build runs on.
    pub fn current() -> Platform {
        if cfg!(windows) {
            Platform::Windows
        } else if cfg!(target_os = "macos") {
            Platform::MacOs
        } else {
            Platform::Unix
        }
    }
}

/// True when `p` is an absolute path under `platform`'s rules (checked as text, so every
/// platform's rules can be tested on any host).
fn is_absolute_for(platform: Platform, p: &OsStr) -> bool {
    let s = p.to_string_lossy();
    match platform {
        Platform::Windows => {
            let b = s.as_bytes();
            (b.len() >= 3
                && b[0].is_ascii_alphabetic()
                && b[1] == b':'
                && matches!(b[2], b'\\' | b'/'))
                || s.starts_with("\\\\")
                || s.starts_with("//")
        }
        Platform::MacOs | Platform::Unix => s.starts_with('/'),
    }
}

/// The state directory for `platform`, given an environment lookup and a home directory.
/// Relative or empty values are ignored. `None` when nothing usable is set.
pub fn state_root_for(
    platform: Platform,
    var: &dyn Fn(&str) -> Option<OsString>,
    home: Option<&Path>,
) -> Option<PathBuf> {
    let abs = |v: &OsString| is_absolute_for(platform, v);
    if let Some(dir) = var(STATE_DIR_ENV).filter(abs) {
        return Some(PathBuf::from(dir));
    }
    let home = home.filter(|h| is_absolute_for(platform, h.as_os_str()));
    match platform {
        Platform::Windows => var("LOCALAPPDATA")
            .filter(abs)
            .map(PathBuf::from)
            .or_else(|| home.map(|h| h.join("AppData").join("Local")))
            .map(|base| base.join("hunterkai").join("state")),
        Platform::MacOs => home.map(|h| {
            h.join("Library")
                .join("Application Support")
                .join("hunterkai")
                .join("state")
        }),
        Platform::Unix => var("XDG_STATE_HOME")
            .filter(abs)
            .map(PathBuf::from)
            .or_else(|| home.map(|h| h.join(".local").join("state")))
            .map(|base| base.join("hunterkai")),
    }
}

/// The state directory of this user on this machine.
pub fn default_state_root() -> Option<PathBuf> {
    let home = std::env::home_dir();
    state_root_for(
        Platform::current(),
        &|k: &str| std::env::var_os(k),
        home.as_deref(),
    )
}

/// The exact bytes of a path, for hashing (UTF-16 code units on Windows).
fn path_bytes(p: &Path) -> Vec<u8> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        p.as_os_str().as_bytes().to_vec()
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        p.as_os_str()
            .encode_wide()
            .flat_map(u16::to_le_bytes)
            .collect()
    }
    #[cfg(not(any(unix, windows)))]
    {
        p.to_string_lossy().as_bytes().to_vec()
    }
}

/// A repository's id: 32 hex digits of BLAKE3 over its canonical root path. Two paths to the
/// same directory (symlinks, `..`, different case on Windows) give the same id.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RepoId(String);

impl RepoId {
    /// The id of the repository rooted at `root` (which must exist).
    pub fn for_root(root: &Path) -> Result<RepoId, LedgerError> {
        let canonical = std::fs::canonicalize(root).map_err(io("resolve", root))?;
        Ok(RepoId::of_canonical(&canonical))
    }

    /// The id of an already canonical path (no file-system access).
    pub fn of_canonical(canonical: &Path) -> RepoId {
        let bytes = path_bytes(canonical);
        let mut h = blake3::Hasher::new();
        h.update(b"hunterkai-repo-id-v1\0");
        h.update(if cfg!(windows) {
            b"utf16le\0"
        } else {
            b"bytes\0\0\0"
        });
        h.update(&(bytes.len() as u64).to_le_bytes());
        h.update(&bytes);
        RepoId(h.finalize().to_hex()[..32].to_string())
    }

    /// Parse an id from its text form (32 lowercase hex digits).
    pub fn parse(s: &str) -> Option<RepoId> {
        (s.len() == 32 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
            .then(|| RepoId(s.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for RepoId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Windows device names that cannot be file names on Windows, whatever the extension.
const RESERVED: [&str; 22] = [
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

/// Check that `name` is a safe single path component on every platform: 1 to 128 characters of
/// `A-Z a-z 0-9 . _ -`, starting and ending with a letter or digit, and not a Windows device
/// name.
pub fn check_name(name: &str) -> Result<(), LedgerError> {
    let b = name.as_bytes();
    let ok = (1..=128).contains(&b.len())
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
        && b.first().is_some_and(u8::is_ascii_alphanumeric)
        && b.last().is_some_and(u8::is_ascii_alphanumeric)
        && !RESERVED.contains(
            &name
                .split('.')
                .next()
                .unwrap_or("")
                .to_ascii_lowercase()
                .as_str(),
        );
    if ok {
        Ok(())
    } else {
        Err(LedgerError::InvalidName(name.chars().take(200).collect()))
    }
}

/// A scan id: a safe directory name under `runs/`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ScanId(String);

impl ScanId {
    /// Validate a scan id chosen by the caller.
    pub fn new(id: impl Into<String>) -> Result<ScanId, LedgerError> {
        let id = id.into();
        check_name(&id)?;
        Ok(ScanId(id))
    }

    /// A fresh id: the UTC time followed by 8 random hex digits, for example
    /// `20261111T100000Z-3fa2b1c0`. Ids from later seconds sort after earlier ones.
    pub fn generate(unix_secs: u64) -> Result<ScanId, LedgerError> {
        let suffix = crate::filesystem::random_hex(4)?;
        ScanId::new(format!("{}-{suffix}", crate::time::compact(unix_secs)))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for ScanId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Fail when the state directory lies inside the scanned tree (both must exist).
pub fn ensure_outside(state_root: &Path, scan_root: &Path) -> Result<(), LedgerError> {
    let state = std::fs::canonicalize(state_root).map_err(io("resolve", state_root))?;
    let root = std::fs::canonicalize(scan_root).map_err(io("resolve", scan_root))?;
    if state.starts_with(&root) {
        return Err(LedgerError::StateInsideTree { state, root });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<OsString> + 'a {
        move |k| {
            pairs
                .iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| OsString::from(v))
        }
    }

    #[test]
    fn windows_uses_local_app_data() {
        let e = env(&[("LOCALAPPDATA", "C:\\Users\\u\\AppData\\Local")]);
        assert_eq!(
            state_root_for(Platform::Windows, &e, None),
            Some(
                PathBuf::from("C:\\Users\\u\\AppData\\Local")
                    .join("hunterkai")
                    .join("state")
            )
        );
        let none = env(&[("LOCALAPPDATA", "relative\\dir")]);
        let home = PathBuf::from("C:\\Users\\u");
        assert_eq!(
            state_root_for(Platform::Windows, &none, Some(&home)),
            Some(
                home.join("AppData")
                    .join("Local")
                    .join("hunterkai")
                    .join("state")
            )
        );
    }

    #[test]
    fn macos_uses_application_support() {
        let home = PathBuf::from("/Users/u");
        assert_eq!(
            state_root_for(Platform::MacOs, &env(&[]), Some(&home)),
            Some(
                home.join("Library")
                    .join("Application Support")
                    .join("hunterkai")
                    .join("state")
            )
        );
    }

    #[test]
    fn unix_follows_xdg() {
        let home = PathBuf::from("/home/u");
        let xdg = env(&[("XDG_STATE_HOME", "/var/state/u")]);
        assert_eq!(
            state_root_for(Platform::Unix, &xdg, Some(&home)),
            Some(PathBuf::from("/var/state/u").join("hunterkai"))
        );
        let relative = env(&[("XDG_STATE_HOME", "state")]);
        assert_eq!(
            state_root_for(Platform::Unix, &relative, Some(&home)),
            Some(home.join(".local").join("state").join("hunterkai"))
        );
        assert_eq!(state_root_for(Platform::Unix, &env(&[]), None), None);
        let relative_home = PathBuf::from("home/u");
        assert_eq!(
            state_root_for(Platform::Unix, &env(&[]), Some(&relative_home)),
            None
        );
    }

    #[test]
    fn the_override_wins_when_absolute() {
        let e = env(&[
            (STATE_DIR_ENV, "/tmp/hunterkai-state"),
            ("XDG_STATE_HOME", "/x"),
        ]);
        assert_eq!(
            state_root_for(Platform::Unix, &e, None),
            Some(PathBuf::from("/tmp/hunterkai-state"))
        );
        let e = env(&[(STATE_DIR_ENV, "D:/state")]);
        assert_eq!(
            state_root_for(Platform::Windows, &e, None),
            Some(PathBuf::from("D:/state"))
        );
        let e = env(&[(STATE_DIR_ENV, "rel"), ("XDG_STATE_HOME", "/x")]);
        assert_eq!(
            state_root_for(Platform::Unix, &e, None),
            Some(PathBuf::from("/x").join("hunterkai"))
        );
    }

    #[test]
    fn repo_ids_are_stable_hex() {
        let a = RepoId::of_canonical(Path::new("/srv/repo"));
        let b = RepoId::of_canonical(Path::new("/srv/repo"));
        let c = RepoId::of_canonical(Path::new("/srv/repo2"));
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.as_str().len(), 32);
        assert_eq!(RepoId::parse(a.as_str()), Some(a.clone()));
        assert_eq!(RepoId::parse("XYZ"), None);
    }

    #[test]
    fn names_are_single_safe_components() {
        for good in ["a", "run-01", "20261111T100000Z-3fa2b1c0", "x.y_z"] {
            assert!(check_name(good).is_ok(), "{good}");
        }
        let long = "a".repeat(129);
        for bad in [
            "", ".", "..", "../x", "a/b", "a\\b", "-a", "a-", "a.", "con", "NUL.txt", "lpt1",
            "a b", "é", "a\u{0}", &long,
        ] {
            assert!(check_name(bad).is_err(), "{bad:?}");
        }
        let id = ScanId::generate(1_794_391_200).unwrap();
        assert!(id.as_str().starts_with("20261111T100000Z-"));
        assert_eq!(id.as_str().len(), "20261111T100000Z-".len() + 8);
    }
}

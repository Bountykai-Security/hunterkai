//! Per-file classification: the size cap, the kind, the content sniffs and the content hash.
//!
//! Files are classified independently of each other, so the work runs on a thread pool and the
//! result does not depend on the number of threads: each file's outcome is a function of its
//! path, its bytes and the configuration only, and the outcomes keep the walk's order. How many
//! threads read and hash is [`read_threads`].

use std::path::Path;

use hunterkai_core::config::ScanConfig;
use hunterkai_core::hash::content_hash;
use hunterkai_core::ledger::{FileStatus, SkipRule};
use hunterkai_core::{FileKind, LangFamily};
use rayon::prelude::*;

use crate::reader::{self, ReadFailure};
use crate::walk::Entry;
use crate::{FileFlags, MAX_READ_BYTES, UniverseFile, names, packed, sniff};

/// Below this many files, threads cost more than they save.
const PARALLEL_MIN_FILES: usize = 256;

/// The `what` of a template's `not-analysed` row.
pub const NOT_ANALYSED_TEMPLATE: &str = "template";

/// The `what` of an infrastructure-as-code file's `not-analysed` row.
pub const NOT_ANALYSED_IAC: &str = "infrastructure as code";

/// The largest file that is read: the configured cap, never more than [`MAX_READ_BYTES`].
pub(crate) fn read_cap(cfg: &ScanConfig) -> u64 {
    cfg.max_file_bytes.min(MAX_READ_BYTES)
}

/// The threads that read, sniff and hash the `files` entries of a walk: one below 256 entries,
/// where threads cost more than they save; otherwise the scan's thread count when it gives one
/// ([`ScanConfig::threads`], `--threads N`), so that a scan told to use few threads never reads
/// with more, and one per available core when it does not. Nothing else sets the count, no
/// environment variable either, and no result depends on it.
pub fn read_threads(cfg: &ScanConfig, files: usize) -> usize {
    if files < PARALLEL_MIN_FILES {
        return 1;
    }
    match cfg.threads {
        Some(n) if n > 0 => n,
        _ => std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get),
    }
}

/// Classify every entry of the walk, keeping their order.
pub(crate) fn classify_all(entries: Vec<Entry>, cfg: &ScanConfig) -> Vec<UniverseFile> {
    let cap = read_cap(cfg);
    let threads = read_threads(cfg, entries.len());
    if threads == 1 {
        return entries.into_iter().map(|e| classify(e, cap)).collect();
    }
    match rayon::ThreadPoolBuilder::new().num_threads(threads).build() {
        Ok(pool) => pool.install(|| entries.into_par_iter().map(|e| classify(e, cap)).collect()),
        // No threads available: the same result, one file at a time.
        Err(_) => entries.into_iter().map(|e| classify(e, cap)).collect(),
    }
}

/// The outcome for one regular file.
struct Decision {
    kind: FileKind,
    size: u64,
    hash: Option<String>,
    status: Option<FileStatus>,
}

fn classify(entry: Entry, cap: u64) -> UniverseFile {
    let Entry {
        path,
        abs,
        kind,
        size,
        mut flags,
        status,
        ignored_unless_code,
    } = entry;
    let d = match status {
        Some(status) => {
            // The ledger and a diff scan name the source files that ignore rules leave out.
            let ignored = FileStatus::Skipped {
                rule: SkipRule::GitIgnored,
            };
            Decision {
                kind: if status == ignored {
                    kind_of(&path, &abs, kind, &mut flags)
                } else {
                    kind
                },
                size,
                hash: None,
                status: Some(status),
            }
        }
        None => decide(
            &path,
            &abs,
            kind,
            size,
            cap,
            ignored_unless_code,
            &mut flags,
        ),
    };
    UniverseFile {
        path,
        abs,
        kind: d.kind,
        size: d.size,
        hash: d.hash,
        status: d.status,
        flags,
    }
}

/// The kind of a file: the one its name gives it, or, when a name without an extension gives it
/// none, the language its `#!` line names.
fn kind_of(path: &str, abs: &Path, kind: FileKind, flags: &mut FileFlags) -> FileKind {
    if kind != FileKind::Other || names::has_extension(path) {
        return kind;
    }
    let lang = reader::read_prefix(abs, sniff::SHEBANG_PEEK_BYTES)
        .ok()
        .and_then(|head| sniff::shebang_lang(&head));
    flags.kind_from_shebang = lang.is_some();
    lang.map_or(kind, FileKind::Source)
}

/// Decide a regular file the walk left open. Order: too large, kind (after the `#!`
/// refinement), unreadable, LFS pointer, binary, minified (the output of a bundler included);
/// otherwise it waits for analysis. With
/// `ignored_unless_code`, a file of any other kind than source code is `git-ignored`.
fn decide(
    path: &str,
    abs: &Path,
    mut kind: FileKind,
    size: u64,
    cap: u64,
    ignored_unless_code: bool,
    flags: &mut FileFlags,
) -> Decision {
    let skipped = |kind, size, rule| Decision {
        kind,
        size,
        hash: None,
        status: Some(FileStatus::Skipped { rule }),
    };
    if size > cap && (kind.is_code() || !ignored_unless_code) {
        return skipped(kind, size, SkipRule::TooLarge);
    }
    kind = kind_of(path, abs, kind, flags);
    if ignored_unless_code && !kind.is_code() {
        return skipped(kind, size, SkipRule::GitIgnored);
    }
    let not_analysed = |kind, what: &str| Decision {
        kind,
        size,
        hash: None,
        status: Some(FileStatus::NotAnalysed {
            what: what.to_owned(),
        }),
    };
    match kind {
        FileKind::Template => return not_analysed(kind, NOT_ANALYSED_TEMPLATE),
        FileKind::Iac => return not_analysed(kind, NOT_ANALYSED_IAC),
        FileKind::Other | FileKind::Declarations => {
            return skipped(kind, size, SkipRule::UnsupportedLanguage);
        }
        _ => {}
    }
    let content = match reader::read_capped(abs, cap) {
        Ok(content) => content,
        Err(ReadFailure::TooLarge) => {
            // It grew after the walk measured it.
            flags.too_large = true;
            let now = std::fs::symlink_metadata(abs).map_or(0, |m| m.len());
            return skipped(kind, now.max(cap.saturating_add(1)), SkipRule::TooLarge);
        }
        Err(ReadFailure::Io(_)) => return skipped(kind, size, SkipRule::Unreadable),
    };
    flags.generated_banner = sniff::has_generated_banner(&content);
    let rule = if sniff::is_lfs_pointer(&content) {
        Some(SkipRule::LfsPointer)
    } else if sniff::is_binary(&content) && !may_be_code_with_nul(kind, &content) {
        Some(SkipRule::Binary)
    } else if is_javascript_family_source(kind)
        && (packed::is_packed_script(&content)
            || (names::has_content_hash(path) && sniff::is_bundler_output(&content)))
    {
        Some(SkipRule::Minified)
    } else if kind.is_code() && sniff::looks_minified(&content) {
        if is_javascript_family_source(kind) {
            Some(SkipRule::Minified)
        } else {
            // Minification is a JavaScript practice. Code of another language with this shape
            // is unusual enough to deserve analysis; the flag records the shape.
            flags.minified_shape = true;
            None
        }
    } else {
        None
    };
    Decision {
        kind,
        size: content.len() as u64,
        hash: Some(content_hash(&content)),
        status: rule.map(|rule| FileStatus::Skipped { rule }),
    }
}

/// May a file that holds a NUL byte be code all the same? JavaScript allows one in a string, a
/// template or a comment, so it says nothing about a script unless it stands where only code can
/// be; Python files are judged the same way. In a Vue or Svelte component it can also stand in the
/// markup, or outside every block.
fn may_be_code_with_nul(kind: FileKind, content: &[u8]) -> bool {
    match kind {
        FileKind::Source(_) => !sniff::starts_as_binary(content),
        _ => kind.is_code(),
    }
}

/// JavaScript, TypeScript and TSX source files (not Vue or Svelte components).
fn is_javascript_family_source(kind: FileKind) -> bool {
    matches!(kind, FileKind::Source(lang) if lang.family() == LangFamily::Js)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exclude::Excludes;
    use crate::{Limits, walk};

    /// A tree of `n` small files of a few kinds, in a few directories.
    fn tree(n: usize) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("a temporary directory: {e}"));
        for i in 0..n {
            let sub = dir.path().join(format!("pkg{}", i % 7));
            std::fs::create_dir_all(&sub).unwrap_or_else(|e| panic!("{e}"));
            let (name, text) = match i % 4 {
                0 => (
                    format!("view_{i}.py"),
                    format!("def view_{i}():\n    return {i}\n"),
                ),
                1 => (
                    format!("route{i}.js"),
                    format!("export const route{i} = () => {i};\r\n"),
                ),
                2 => (format!("notes{i}.txt"), format!("note {i}\n")),
                _ => (format!("blob{i}.py"), format!("x = {i}\0\0\0binary\n")),
            };
            std::fs::write(sub.join(name), text).unwrap_or_else(|e| panic!("{e}"));
        }
        dir
    }

    /// The walk's entries of `root` classified with the thread count `threads`, unsorted.
    fn classified(root: &std::path::Path, threads: Option<usize>) -> Vec<UniverseFile> {
        let cfg = ScanConfig {
            threads,
            ..ScanConfig::default()
        };
        let excludes = Excludes::new(&cfg.excludes).unwrap_or_else(|e| panic!("{e}"));
        let found = walk::walk(root, &cfg, Limits::default(), &excludes, None)
            .unwrap_or_else(|e| panic!("the walk: {e}"));
        classify_all(found.entries, &cfg)
    }

    #[test]
    fn classify_order_independent_of_io_threads() {
        let dir = tree(300);
        let root = std::fs::canonicalize(dir.path()).unwrap_or_else(|e| panic!("{e}"));
        let one = classified(&root, Some(1));
        assert_eq!(one.len(), 300);
        assert!(read_threads(&ScanConfig::default(), one.len()) >= 1);
        assert!(one.iter().any(|f| f.hash.is_some()));
        assert!(one.iter().any(|f| f.status.is_some()));
        for threads in [Some(3), None] {
            assert_eq!(classified(&root, threads), one, "{threads:?}");
        }
    }

    #[test]
    fn explicit_threads_limit_io_threads() {
        let with = |threads| ScanConfig {
            threads,
            ..ScanConfig::default()
        };
        let cores = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
        assert_eq!(read_threads(&with(Some(1)), 300), 1);
        assert_eq!(read_threads(&with(Some(3)), 300), 3);
        assert_eq!(read_threads(&with(Some(48)), 300), 48);
        assert_eq!(read_threads(&with(None), 300), cores);
        // A walk this small is read on one thread whatever the scan's thread count.
        assert_eq!(read_threads(&with(Some(3)), PARALLEL_MIN_FILES - 1), 1);
        assert_eq!(read_threads(&with(None), 10), 1);
    }
}

//! Print a summary of a directory's universe: rows by status, skipped directories by rule, how
//! the universe was listed, and the time the enumeration took. It prints counts only, never
//! paths or contents. `--walk` turns Git's listing off, to compare the two.
//!
//! ```text
//! cargo run --release -p hunterkai-universe --example enumerate -- <directory> [--walk]
//! ```

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

use hunterkai_core::config::ScanConfig;
use hunterkai_core::ledger::FileStatus;
use hunterkai_universe::{GitListing, UniverseOptions};

fn status_label(status: Option<&FileStatus>) -> String {
    match status {
        None => "pending (analysed by a later stage)".to_owned(),
        Some(FileStatus::Skipped { rule }) => format!("skipped: {}", rule.label()),
        Some(FileStatus::NotAnalysed { what }) => format!("not analysed: {what}"),
        Some(FileStatus::Capped { bound, .. }) => format!("capped: {bound}"),
        Some(other) => format!("{other:?}"),
    }
}

fn main() -> ExitCode {
    let mut root: Option<PathBuf> = None;
    let mut options = UniverseOptions::default();
    for arg in std::env::args_os().skip(1) {
        if arg == "--walk" {
            options.git.enabled = false;
        } else if root.is_none() {
            root = Some(PathBuf::from(arg));
        } else {
            root = None;
            break;
        }
    }
    let Some(root) = root else {
        eprintln!("usage: enumerate <directory> [--walk]");
        return ExitCode::from(2);
    };
    let start = Instant::now();
    let universe =
        match hunterkai_universe::enumerate_with_options(&root, &ScanConfig::default(), &options) {
            Ok(u) => u,
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::FAILURE;
            }
        };
    let elapsed = start.elapsed();

    let mut by_status: BTreeMap<String, u64> = BTreeMap::new();
    for f in &universe.files {
        *by_status
            .entry(status_label(f.status.as_ref()))
            .or_default() += 1;
    }
    let mut by_rule: BTreeMap<&str, (u64, u64, u64)> = BTreeMap::new();
    for d in &universe.skipped_dirs {
        let e = by_rule.entry(d.rule.label()).or_default();
        e.0 += 1;
        e.1 += d.files;
        e.2 += u64::from(d.uncounted);
    }
    let hashed = universe.files.iter().filter(|f| f.hash.is_some()).count();

    match &universe.git {
        GitListing::Listed {
            paths,
            uncounted_dirs,
        } => println!(
            "listing: Git ({paths} entries listed, {uncounted_dirs} skipped directories not counted)"
        ),
        GitListing::Walked { reason, .. } => {
            println!("listing: the walk alone ({})", reason.code());
        }
    }
    println!("files in the universe: {}", universe.file_count());
    println!(
        "file rows: {} ({hashed} read and hashed)",
        universe.files.len()
    );
    for (label, n) in &by_status {
        println!("  {label}: {n}");
    }
    println!("skipped directories: {}", universe.skipped_dirs.len());
    for (rule, (dirs, files, uncounted)) in &by_rule {
        println!("  {rule}: {dirs} directories, {files} files, {uncounted} not counted");
    }
    println!("ignore files: {}", universe.ignore_files.len());
    println!("complete: {}", universe.is_complete());
    println!("elapsed: {:.2?}", elapsed);
    ExitCode::SUCCESS
}

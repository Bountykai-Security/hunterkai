//! Embed every spec pack under `specs/python`, `specs/js` (shipped) and `specs/test` (tests only).
//!
//! The generated table names each pack relative to this crate's manifest directory
//! (`include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../specs/..."))`), never by an absolute
//! path: the compiler resolves `CARGO_MANIFEST_DIR` for the checkout it compiles, so a target
//! directory that was moved, copied or shared with another checkout can never embed that other
//! checkout's packs. The `rerun-if-changed` paths are relative to the package root for the same
//! reason. `tests/embedded_packs.rs` checks both.

use std::fs;
use std::path::{Path, PathBuf};

/// The spec directory, relative to this crate's manifest directory (forward slashes).
const SPECS_FROM_MANIFEST: &str = "../../specs";

fn collect(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            collect(&p, out);
        } else if matches!(p.extension().and_then(|x| x.to_str()), Some("yaml" | "yml")) {
            out.push(p);
        }
    }
}

/// The path of `file` under `root`, with forward slashes.
fn relative(root: &Path, file: &Path) -> String {
    file.strip_prefix(root)
        .unwrap_or(file)
        .to_string_lossy()
        .replace('\\', "/")
}

fn table(root: &Path, subdirs: &[&str]) -> String {
    let mut files = Vec::new();
    for s in subdirs {
        collect(&root.join(s), &mut files);
    }
    files.sort();
    let mut s = String::from("&[\n");
    for f in &files {
        let rel = relative(root, f);
        let from_manifest = format!("/{SPECS_FROM_MANIFEST}/{rel}");
        s.push_str(&format!(
            "    ({rel:?}, include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\"), {from_manifest:?}))),\n"
        ));
    }
    s.push(']');
    s
}

fn main() {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("manifest dir"));
    let root = manifest.join(SPECS_FROM_MANIFEST);
    // Relative to the package root, as Cargo reads them.
    println!("cargo:rerun-if-changed={SPECS_FROM_MANIFEST}");
    for s in ["python", "js", "test"] {
        println!("cargo:rerun-if-changed={SPECS_FROM_MANIFEST}/{s}");
    }
    let mut files = Vec::new();
    collect(&root, &mut files);
    files.sort();
    for f in &files {
        println!(
            "cargo:rerun-if-changed={SPECS_FROM_MANIFEST}/{}",
            relative(&root, f)
        );
    }
    let code = format!(
        "/// Shipped packs: (path under specs/, YAML text).\npub const PACKS: &[(&str, &str)] = {};\n\n/// Test-only packs.\npub const TEST_PACKS: &[(&str, &str)] = {};\n",
        table(&root, &["python", "js"]),
        table(&root, &["test"])
    );
    let out = PathBuf::from(std::env::var("OUT_DIR").expect("out dir")).join("builtin_packs.rs");
    fs::write(out, code).expect("write builtin_packs.rs");
}

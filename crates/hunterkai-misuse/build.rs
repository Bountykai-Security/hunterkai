//! Embed the misuse rule files: everything under `rules/misuse/`, plus `rules/secrets.yaml` and
//! `rules/workflows.yaml`. Fix notes (`rules/fix-notes/*.md`) are documentation and are not
//! embedded; a test checks that every fix note a rule names exists.
//!
//! The generated table names each file relative to this crate's manifest directory
//! (`include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../rules/..."))`), never by an absolute
//! path: the compiler resolves `CARGO_MANIFEST_DIR` for the checkout it compiles, so a target
//! directory that was moved, copied or shared with another checkout can never embed that other
//! checkout's rules. The `rerun-if-changed` paths are relative to the package root for the same
//! reason. `tests/embedded_rules.rs` checks both.

use std::fs;
use std::path::{Path, PathBuf};

/// The rules directory, relative to this crate's manifest directory (forward slashes).
const RULES_FROM_MANIFEST: &str = "../../rules";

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

fn main() {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("manifest dir"));
    let root = manifest.join(RULES_FROM_MANIFEST);
    // Relative to the package root, as Cargo reads them.
    println!("cargo:rerun-if-changed={RULES_FROM_MANIFEST}");
    println!("cargo:rerun-if-changed={RULES_FROM_MANIFEST}/misuse");

    let mut files = Vec::new();
    collect(&root.join("misuse"), &mut files);
    for name in ["secrets.yaml", "workflows.yaml"] {
        let p = root.join(name);
        println!("cargo:rerun-if-changed={RULES_FROM_MANIFEST}/{name}");
        if p.is_file() {
            files.push(p);
        }
    }
    files.sort();
    files.dedup();

    let mut table = String::from("&[\n");
    for f in &files {
        let rel = relative(&root, f);
        println!("cargo:rerun-if-changed={RULES_FROM_MANIFEST}/{rel}");
        let from_manifest = format!("/{RULES_FROM_MANIFEST}/{rel}");
        table.push_str(&format!(
            "    ({rel:?}, include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\"), {from_manifest:?}))),\n"
        ));
    }
    table.push(']');

    let code = format!(
        "/// Shipped rule files: (path under rules/, YAML text).\npub const RULE_FILES: &[(&str, &str)] = {table};\n"
    );
    let out = PathBuf::from(std::env::var("OUT_DIR").expect("out dir")).join("builtin_rules.rs");
    fs::write(out, code).expect("write builtin_rules.rs");
}

//! Embed the fix notes (`rules/fix-notes/*.md`): the engine's own text on what is wrong with a
//! finding and how to fix it, which explanations and SARIF rule help print.
//!
//! The generated table names each file relative to this crate's manifest directory
//! (`include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../rules/..."))`), never by an absolute
//! path, so a target directory shared with another checkout cannot embed that checkout's notes.

use std::fs;
use std::path::PathBuf;

/// The notes' directory, relative to this crate's manifest directory (forward slashes).
const NOTES_FROM_MANIFEST: &str = "../../rules/fix-notes";

fn main() {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("manifest dir"));
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed={NOTES_FROM_MANIFEST}");
    let entries = fs::read_dir(manifest.join(NOTES_FROM_MANIFEST)).expect("the fix notes");
    let mut ids: Vec<String> = entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            name.strip_suffix(".md").map(str::to_string)
        })
        .collect();
    ids.sort();

    let mut table = String::from("&[\n");
    for id in &ids {
        println!("cargo:rerun-if-changed={NOTES_FROM_MANIFEST}/{id}.md");
        let from_manifest = format!("/{NOTES_FROM_MANIFEST}/{id}.md");
        table.push_str(&format!(
            "    ({id:?}, include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\"), {from_manifest:?}))),\n"
        ));
    }
    table.push(']');
    let code = format!(
        "/// Shipped fix notes, sorted by id: (id, Markdown text).\n\
         const NOTE_FILES: &[(&str, &str)] = {table};\n"
    );
    let out = PathBuf::from(std::env::var("OUT_DIR").expect("out dir")).join("fix_notes.rs");
    fs::write(out, code).expect("write fix_notes.rs");
}

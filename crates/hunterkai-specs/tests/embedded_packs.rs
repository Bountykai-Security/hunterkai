//! The build script embeds the spec packs of this checkout, by paths relative to the crate's
//! manifest directory. A table that named packs by absolute path would embed whatever checkout
//! first wrote a shared or moved target directory; these tests fail on such a table.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

/// The generated table, as the build script wrote it.
const GENERATED: &str = include_str!(concat!(env!("OUT_DIR"), "/builtin_packs.rs"));

/// The same table, compiled into this test.
mod generated {
    include!(concat!(env!("OUT_DIR"), "/builtin_packs.rs"));
}

fn specs_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../specs")
}

fn packs_on_disk(dir: &Path, root: &Path, out: &mut BTreeSet<String>) {
    for entry in fs::read_dir(dir).unwrap().flatten() {
        let p = entry.path();
        if p.is_dir() {
            packs_on_disk(&p, root, out);
        } else if matches!(p.extension().and_then(|x| x.to_str()), Some("yaml" | "yml")) {
            let rel = p
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            out.insert(rel);
        }
    }
}

#[test]
fn every_pack_is_named_relative_to_the_manifest_directory() {
    let includes = GENERATED.matches("include_str!(").count();
    assert!(includes > 0, "the table embeds no pack");
    let relative = GENERATED
        .matches("include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/../../specs/")
        .count();
    assert_eq!(includes, relative, "a pack is embedded by an absolute path");
    let manifest = env!("CARGO_MANIFEST_DIR");
    for form in [manifest.to_string(), manifest.replace('\\', "/")] {
        assert!(
            !GENERATED.contains(&form),
            "the table holds this checkout's absolute path"
        );
    }
}

#[test]
fn the_embedded_packs_are_this_checkouts_files() {
    let root = specs_dir();
    let mut on_disk = BTreeSet::new();
    packs_on_disk(&root, &root, &mut on_disk);
    let embedded: BTreeSet<String> = generated::PACKS
        .iter()
        .chain(generated::TEST_PACKS)
        .map(|(path, _)| (*path).to_string())
        .collect();
    assert_eq!(embedded, on_disk);
    for (path, text) in generated::PACKS.iter().chain(generated::TEST_PACKS) {
        let disk = fs::read_to_string(root.join(path)).unwrap();
        assert_eq!(*text, disk, "{path} differs from the file in this checkout");
    }
}

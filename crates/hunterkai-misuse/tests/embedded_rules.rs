//! The build script embeds the rule files of this checkout, by paths relative to the crate's
//! manifest directory. A table that named files by absolute path would embed whatever checkout
//! first wrote a shared or moved target directory; these tests fail on such a table.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

/// The generated table, as the build script wrote it.
const GENERATED: &str = include_str!(concat!(env!("OUT_DIR"), "/builtin_rules.rs"));

/// The same table, compiled into this test.
mod generated {
    include!(concat!(env!("OUT_DIR"), "/builtin_rules.rs"));
}

fn rules_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules")
}

fn yaml_files(dir: &Path, root: &Path, out: &mut BTreeSet<String>) {
    for entry in fs::read_dir(dir).unwrap().flatten() {
        let p = entry.path();
        if p.is_dir() {
            yaml_files(&p, root, out);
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
fn every_rule_file_is_named_relative_to_the_manifest_directory() {
    let includes = GENERATED.matches("include_str!(").count();
    assert!(includes > 0, "the table embeds no rule file");
    let relative = GENERATED
        .matches("include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/../../rules/")
        .count();
    assert_eq!(
        includes, relative,
        "a rule file is embedded by an absolute path"
    );
    let manifest = env!("CARGO_MANIFEST_DIR");
    for form in [manifest.to_string(), manifest.replace('\\', "/")] {
        assert!(
            !GENERATED.contains(&form),
            "the table holds this checkout's absolute path"
        );
    }
}

#[test]
fn the_embedded_rules_are_this_checkouts_files() {
    let root = rules_dir();
    let mut on_disk = BTreeSet::new();
    yaml_files(&root.join("misuse"), &root, &mut on_disk);
    for name in ["secrets.yaml", "workflows.yaml"] {
        if root.join(name).is_file() {
            on_disk.insert(name.to_string());
        }
    }
    let embedded: BTreeSet<String> = generated::RULE_FILES
        .iter()
        .map(|(path, _)| (*path).to_string())
        .collect();
    assert_eq!(embedded, on_disk);
    for (path, text) in generated::RULE_FILES {
        let disk = fs::read_to_string(root.join(path)).unwrap();
        assert_eq!(*text, disk, "{path} differs from the file in this checkout");
    }
}

#[test]
fn the_rules_hash_names_the_embedded_rules() {
    let hash = hunterkai_misuse::builtin_rules_hash();
    assert!(hash.starts_with("rules1-"), "{hash}");
    assert_eq!(hash.len(), "rules1-".len() + 24);
    assert_eq!(hash, hunterkai_misuse::builtin_rules_hash());
}

//! The files of a scan that name the functions findings depend on.
//!
//! What a function returns is judged where the function is called. The check of its own file
//! follows the calls it sees there; whether another file has the function called too shows only
//! once every file of the scan is known.

use std::collections::BTreeSet;

use hunterkai_core::FileKind;
use hunterkai_core::ledger::FileStatus;
use hunterkai_misuse::{MisuseFinding, ProjectUses};
use hunterkai_universe::Universe;

use crate::test_scope::TestScope;

/// Look for the functions that `findings` depend on ([`MisuseFinding::returned_by`]) in the text
/// of the scan's files, and tell `uses` which files name them.
///
/// Source code, templates and configuration files are searched, since each can have a function
/// called. Files in test scope are not: what a test does with a value protects nothing. Nothing
/// is read when no finding depends on a function.
pub fn find<'f>(
    uses: &mut ProjectUses,
    findings: impl IntoIterator<Item = &'f MisuseFinding>,
    universe: &Universe,
    tests: &TestScope,
) {
    let functions: BTreeSet<&str> = findings
        .into_iter()
        .flat_map(|f| f.returned_by.iter().map(String::as_str))
        .collect();
    if functions.is_empty() {
        return;
    }
    let test_scope: BTreeSet<String> = tests.scope_files().into_iter().collect();
    for file in &universe.files {
        let skipped = matches!(file.status, Some(FileStatus::Skipped { .. }));
        if skipped || !may_name_functions(file.kind) || test_scope.contains(&file.path) {
            continue;
        }
        uses.add_text(&file.path, file.read().ok().as_deref(), &functions);
    }
}

/// Can a file of this kind have a function called by its name?
fn may_name_functions(kind: FileKind) -> bool {
    match kind {
        FileKind::Source(_)
        | FileKind::Vue
        | FileKind::Svelte
        | FileKind::Template
        | FileKind::Workflow
        | FileKind::Manifest
        | FileKind::Config
        | FileKind::Iac => true,
        FileKind::Lockfile | FileKind::Declarations | FileKind::Other => false,
    }
}

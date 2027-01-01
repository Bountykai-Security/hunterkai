//! What the files of a scan say about the settings some findings lie in.
//!
//! Whether a module of settings is only for the people who develop the application shows in the
//! other files: which of them import it, extend its classes or start a server with it.

use std::collections::{BTreeMap, BTreeSet};

use hunterkai_core::ledger::{FileStatus, SkipRule};
use hunterkai_flow::CappedStage;
use hunterkai_misuse::{DevelopmentSettings, MisuseFinding, RefusedName};
use hunterkai_universe::Universe;

use crate::test_scope::TestScope;

/// Ask the files of the scan about the settings that `findings`, each with the path of its file,
/// lie in ([`MisuseFinding::development`]). `refused` are the names that each file, by its path,
/// only refuses the value of.
///
/// Files in test scope are not read: which settings a test runs with says nothing about the
/// application. Files that no stage analyses are, because a start script or the unit file of a
/// service is where a server gets its settings, and so are generated ones. Python code of the
/// application that nobody can read, or that is too large to, may say anything. Nothing is read
/// when no finding has a sign of settings for development.
pub fn ask<'f>(
    findings: impl IntoIterator<Item = (&'f str, &'f MisuseFinding)>,
    refused: &BTreeMap<String, Vec<RefusedName>>,
    universe: &Universe,
    tests: &TestScope,
) -> DevelopmentSettings {
    let mut settings = DevelopmentSettings::of(findings);
    if settings.is_empty() {
        return settings;
    }
    let test_scope: BTreeSet<String> = tests.scope_files().into_iter().collect();
    for file in &universe.files {
        if !DevelopmentSettings::reads(&file.path, file.kind) || test_scope.contains(&file.path) {
            continue;
        }
        let text = match &file.status {
            Some(FileStatus::Skipped { rule }) => match rule {
                SkipRule::UnsupportedLanguage | SkipRule::Generated | SkipRule::Minified => {
                    file.read().ok()
                }
                SkipRule::TooLarge | SkipRule::Unreadable | SkipRule::LfsPointer
                    if file.kind.is_code() =>
                {
                    None
                }
                _ => continue,
            },
            _ => file.read().ok(),
        };
        if let Some(names) = refused.get(&file.path) {
            settings.add_refused(&file.path, names);
        }
        settings.add_text(&file.path, file.kind, text.as_deref());
    }
    settings
}

/// The row that says that there was too much to compare, so that no finding is held for this
/// reason.
pub fn capped(settings: &DevelopmentSettings) -> Option<CappedStage> {
    settings.is_capped().then(|| CappedStage {
        stage: "settings-for-development".to_string(),
        bound: "comparisons".to_string(),
        hits: 1,
    })
}

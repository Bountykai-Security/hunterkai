//! Settings of a developer's own computer, scanned as whole cases: the findings in them are held
//! at Plausible, and the same settings where the application serves others stay misuse present.

use hunterkai_conformance::fixture_root;
use hunterkai_conformance::pipeline::{self, MisuseHit};
use hunterkai_core::BlockingCause;
use hunterkai_flow::FlowOptions;
use hunterkai_specs::SpecSet;

/// The misuse findings of a case, which is a directory or one file.
fn findings(case: &str) -> Vec<MisuseHit> {
    findings_beside(case, None)
}

/// The same, with one more file at the top of the scanned folder: its path and its text.
fn findings_beside(case: &str, more: Option<(&str, &str)>) -> Vec<MisuseHit> {
    let dir = tempfile::tempdir().expect("a temporary directory");
    copy(&fixture_root().join(case), &dir.path().join("case.py"));
    if let Some((path, text)) = more {
        std::fs::write(dir.path().join(path), text).expect("written");
    }
    scan(dir.path())
}

fn scan(folder: &std::path::Path) -> Vec<MisuseHit> {
    let specs = SpecSet::builtin().expect("the built-in spec packs load");
    pipeline::with_analysis_stack(|| {
        pipeline::scan_directory(folder, &specs, &FlowOptions::default())
    })
    .expect("analysis thread")
    .expect("the directory scans")
    .misuse
}

/// Copy a file to `to`, or the content of a directory beside it.
fn copy(from: &std::path::Path, to: &std::path::Path) {
    if from.is_file() {
        std::fs::copy(from, to).expect("copied");
        return;
    }
    let folder = to.parent().expect("a directory");
    for entry in std::fs::read_dir(from).expect("a case") {
        let entry = entry.expect("an entry");
        let mut to = folder.join(entry.file_name());
        if entry.path().is_dir() {
            std::fs::create_dir_all(&to).expect("created");
            to.push("content");
        }
        copy(&entry.path(), &to);
    }
}

#[test]
fn settings_for_development_are_held_and_served_ones_are_not() {
    for (case, count, cause) in [
        (
            "python/misconfiguration/orchard_local_settings",
            3,
            Some(BlockingCause::AssumedSafeUse),
        ),
        ("python/misconfiguration/orchard_served_settings", 3, None),
        (
            "python/hardcoded-secret/kiosk_config_classes.py",
            2,
            Some(BlockingCause::AssumedSafeUse),
        ),
        ("python/hardcoded-secret/kiosk_config_inherited.py", 2, None),
        ("python/hardcoded-secret/planetarium_stage", 1, None),
        ("python/hardcoded-secret/weathervane_start_script", 1, None),
        ("python/misconfiguration/aviary_unit_file", 2, None),
        (
            "python/hardcoded-secret/oven_sample_key_refused.py",
            1,
            Some(BlockingCause::AssumedSafeUse),
        ),
        (
            "python/hardcoded-secret/oven_sample_key_accepted.py",
            1,
            None,
        ),
    ] {
        let found = findings(case);
        assert_eq!(found.len(), count, "{case}: {found:?}");
        for hit in found {
            assert_eq!(hit.finding.blocking_cause, cause, "{case}: {hit:?}");
        }
    }
}

#[test]
fn a_default_that_the_program_goes_on_with_is_listed() {
    let found = findings("python/hardcoded-secret/cinema_default_passwords.py");
    let causes: Vec<_> = found.iter().map(|hit| hit.finding.blocking_cause).collect();
    let refused = Some(BlockingCause::AssumedSafeUse);
    assert_eq!(causes, [refused, None, None], "{found:?}");
}

#[test]
fn a_password_for_another_machine_is_listed_whatever_settings_a_program_runs_with() {
    let mut found = findings("python/hardcoded-secret/bus_departures_benchmark");
    found.sort_by(|a, b| a.path.cmp(&b.path));
    let causes: Vec<_> = found.iter().map(|hit| hit.finding.blocking_cause).collect();
    let own = Some(BlockingCause::AssumedSafeUse);
    assert_eq!(causes, [own, None], "{found:?}");
}

/// A file that no stage analyses still says with which settings a server starts.
#[test]
fn settings_that_a_start_script_names_are_listed() {
    let case = "python/misconfiguration/orchard_local_settings";
    let production =
        "web: DJANGO_SETTINGS_MODULE=orchard.settings.production gunicorn orchard.wsgi\n";
    let script = "gunicorn orchard.wsgi --env DJANGO_SETTINGS_MODULE=orchard.settings.local\n";
    let program =
        "import os\n\nos.environ[\"DJANGO_SETTINGS_MODULE\"] = \"orchard.settings.local\"\n";
    let held = Some(BlockingCause::AssumedSafeUse);
    for (path, text, cause) in [
        ("Procfile", production, held),
        // With settings for production beside them, a container may be one for development.
        ("Procfile", script, held),
        ("orchard.wsgi", program, None),
    ] {
        let found = findings_beside(case, Some((path, text)));
        assert_eq!(found.len(), 3, "{path}: {found:?}");
        for hit in found {
            assert_eq!(hit.finding.blocking_cause, cause, "{path}: {hit:?}");
        }
    }

    // The only settings that answer nothing but their own machine, until a script serves them.
    let folder = tempfile::tempdir().expect("a temporary directory");
    let write = |path: &str, text: &str| {
        let path = folder.path().join(path);
        std::fs::create_dir_all(path.parent().expect("a folder")).expect("created");
        std::fs::write(path, text).expect("written");
    };
    write(
        "orchard/settings.py",
        "DEBUG = True\nALLOWED_HOSTS = [\"localhost\"]\n",
    );
    let causes = || -> Vec<_> {
        let found = scan(folder.path()).into_iter();
        found.map(|hit| hit.finding.blocking_cause).collect()
    };
    assert_eq!(causes(), [held]);
    for path in [
        "Procfile",
        "start.sh",
        "Makefile",
        "web.service",
        "web.conf.j2",
    ] {
        write(
            path,
            "serve: DJANGO_SETTINGS_MODULE=orchard.settings gunicorn\n",
        );
        assert_eq!(causes(), [None], "{path}");
        std::fs::remove_file(folder.path().join(path)).expect("removed");
    }
    // Python code that is too large to read may start one too.
    let limit = hunterkai_core::config::ScanConfig::default().max_file_bytes;
    let length = usize::try_from(limit).expect("a length") + 1;
    write("orchard/data.py", &"#".repeat(length));
    assert_eq!(causes(), [None]);
}

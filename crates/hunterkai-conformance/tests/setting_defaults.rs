//! Findings that a setting decides, scanned as whole cases: the file that gives the setting an
//! insecure default, or a value of a request, leaves the finding misuse present, and the same
//! case without that file holds it at Plausible.

use hunterkai_conformance::fixture_root;
use hunterkai_conformance::pipeline::{self, MisuseHit};
use hunterkai_core::BlockingCause;
use hunterkai_flow::FlowOptions;
use hunterkai_specs::SpecSet;

/// The only misuse finding of a case, scanned without the file `without`.
fn finding(case: &str, files: &[&str], without: Option<&str>) -> MisuseHit {
    let dir = tempfile::tempdir().expect("a temporary directory");
    for file in files.iter().filter(|f| Some(**f) != without) {
        let to = dir.path().join(file);
        std::fs::create_dir_all(to.parent().expect("a directory")).expect("created");
        std::fs::copy(fixture_root().join(case).join(file), to).expect("copied");
    }
    let specs = SpecSet::builtin().expect("the built-in spec packs load");
    let scan = pipeline::with_analysis_stack(|| {
        pipeline::scan_directory(dir.path(), &specs, &FlowOptions::default())
    })
    .expect("analysis thread")
    .expect("the directory scans");
    let mut found = scan.misuse;
    assert_eq!(found.len(), 1, "{case}: {found:?}");
    found.remove(0)
}

#[test]
fn the_file_that_gives_the_default_decides() {
    for (case, path, line, files) in [
        (
            "python/tls-misuse/timetable_feed_defaults",
            "timetable/feed.py",
            9,
            ["timetable/feed.py", "timetable/settings.py"],
        ),
        (
            "js/tls-misuse/plot_queue_caller",
            "lib/queue.js",
            5,
            ["lib/queue.js", "jobs/nightly.js"],
        ),
        (
            "js/tls-misuse/parcel_tracker_route",
            "lib/tracker.js",
            8,
            ["lib/tracker.js", "routes/parcels.js"],
        ),
    ] {
        let hit = finding(case, &files, None);
        assert_eq!(
            (hit.path.as_str(), hit.finding.span.start_line),
            (path, line)
        );
        assert_eq!(hit.finding.blocking_cause, None, "{case}");
        let alone = finding(case, &files, Some(files[1]));
        assert_eq!(
            alone.finding.blocking_cause,
            Some(BlockingCause::ConfiguredSetting),
            "{case}"
        );
    }
}

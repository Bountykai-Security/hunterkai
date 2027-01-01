//! Developer tool: scan a directory or a single file with the conformance pipeline and print
//! what each stage produced.
//!
//! ```text
//! cargo run -p hunterkai-conformance --example scan -- [--ir] [--labels user-input,env] <path>
//! ```
//!
//! A single file is scanned alone, from a temporary directory, the way the fixture runner scans
//! a single-file case. The output lists every file's status, the flow candidates with their
//! witnesses, the Assist pointers, the misuse findings, unmodelled calls and call-site totals; `--ir` adds the
//! lowered IR of every module. The tool only reads the files it is given.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use hunterkai_conformance::fixtures::printable;
use hunterkai_conformance::pipeline::{self, Scan};
use hunterkai_flow::FlowOptions;
use hunterkai_specs::{SourceLabel, SpecSet};

fn main() -> ExitCode {
    let mut ir = false;
    let mut labels: Vec<SourceLabel> = vec![SourceLabel::UserInput];
    let mut target: Option<PathBuf> = None;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--ir" => ir = true,
            "--labels" => {
                let Some(list) = args.next() else {
                    eprintln!("--labels needs a comma-separated list");
                    return ExitCode::FAILURE;
                };
                labels.clear();
                for l in list.split(',') {
                    match serde_json::from_value::<SourceLabel>(serde_json::Value::String(
                        l.trim().to_string(),
                    )) {
                        Ok(label) => labels.push(label),
                        Err(e) => {
                            eprintln!("unknown label {l:?}: {e}");
                            return ExitCode::FAILURE;
                        }
                    }
                }
            }
            _ => target = Some(PathBuf::from(a)),
        }
    }
    let Some(target) = target else {
        eprintln!("usage: scan [--ir] [--labels user-input,env] <directory or file>");
        return ExitCode::FAILURE;
    };
    let specs = match SpecSet::builtin() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("the built-in spec packs do not load: {e}");
            return ExitCode::FAILURE;
        }
    };
    let opts = FlowOptions {
        enabled_labels: labels,
        ..FlowOptions::default()
    };
    let work = match tempfile::Builder::new().prefix("hunterkai-scan-").tempdir() {
        Ok(w) => w,
        Err(e) => {
            eprintln!("cannot create a scan directory: {e}");
            return ExitCode::FAILURE;
        }
    };
    let root = if target.is_file() {
        let Some(name) = target.file_name() else {
            eprintln!("{} has no file name", target.display());
            return ExitCode::FAILURE;
        };
        if let Err(e) = std::fs::copy(&target, work.path().join(name)) {
            eprintln!("cannot copy {}: {e}", target.display());
            return ExitCode::FAILURE;
        }
        work.path().to_path_buf()
    } else {
        target.clone()
    };
    match pipeline::with_analysis_stack(|| pipeline::scan_directory(&root, &specs, &opts)) {
        Ok(Ok(scan)) => {
            print_scan(&scan, ir, &root);
            ExitCode::SUCCESS
        }
        Ok(Err(e)) | Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

fn print_scan(scan: &Scan, ir: bool, root: &Path) {
    println!("# files under {}", printable(&root.display().to_string()));
    for f in &scan.files {
        println!("{} {:?}", printable(&f.path), f.status);
    }
    for d in &scan.skipped_dirs {
        println!(
            "{}/ skipped {:?} ({} files)",
            printable(&d.path),
            d.rule,
            d.files
        );
    }
    println!("\n# flow candidates ({})", scan.flow.candidates.len());
    for c in &scan.flow.candidates {
        println!(
            "{} {}:{} sink {} <- {}:{} sources [{}] edge {:?} cause {:?}",
            c.class,
            printable(&c.sink.path),
            c.sink.span.start_line,
            c.sink_atom,
            printable(&c.source.path),
            c.source.span.start_line,
            c.source_atoms.join(", "),
            c.edge_tier,
            c.blocking_cause
        );
        for s in &c.witness {
            println!(
                "    {:?} {}:{} {:?} {}",
                s.kind,
                printable(&s.location.path),
                s.location.span.start_line,
                s.edge,
                s.note
            );
        }
    }
    println!("\n# misuse findings ({})", scan.misuse.len());
    for m in &scan.misuse {
        println!(
            "{} {}:{} {}",
            m.finding.class,
            printable(&m.path),
            m.finding.span.start_line,
            m.finding.rule_id
        );
    }
    println!("\n# assist pointers ({})", scan.flow.assists.len());
    for p in &scan.flow.assists {
        println!(
            "{} {}:{} {} handler {}",
            p.class,
            printable(&p.location.path),
            p.location.span.start_line,
            p.kind,
            printable(&p.handler)
        );
    }
    println!("\n# unmodelled calls");
    for u in &scan.flow.unmodelled_calls {
        println!("{} ({:?}): {}", u.callee, u.family, u.tainted_calls);
    }
    let t = &scan.flow.call_sites;
    println!(
        "\n# call sites: {} strict, {} wide, {} weak, {} unknown",
        t.strict, t.wide, t.weak, t.unknown
    );
    if !scan.flow.capped.is_empty() {
        println!("\n# capped stages: {:?}", scan.flow.capped);
    }
    println!("\n# flow counters: {:?}", scan.flow.counters);
    if ir {
        for m in &scan.modules {
            println!(
                "\n# IR of {}\n{}",
                printable(&m.path),
                hunterkai_ir::display::dump(m)
            );
        }
    }
}

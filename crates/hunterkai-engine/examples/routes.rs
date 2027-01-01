//! Developer tool: print the route inventory of a directory as JSON, computed in this process
//! (no analysis workers, no run state, no policy). `--text` prints the summary the `inventory`
//! query renders instead.
//!
//! ```text
//! cargo run -p hunterkai-engine --example routes -- [--text] <directory>
//! ```
//!
//! The tool only reads the directory; it never runs any of its code.

use std::process::ExitCode;

use hunterkai_core::config::ScanConfig;
use hunterkai_core::{FileKind, Lang};
use hunterkai_engine::inventory::{self, InventoryOptions};
use hunterkai_flow::FlowOptions;
use hunterkai_ir::Module;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let text = args.iter().any(|a| a == "--text");
    let Some(dir) = args.iter().find(|a| *a != "--text").cloned() else {
        eprintln!("usage: routes [--text] <directory>");
        return ExitCode::FAILURE;
    };
    let config = ScanConfig::default();
    let universe = match hunterkai_universe::enumerate(std::path::Path::new(&dir), &config) {
        Ok(u) => u,
        Err(e) => {
            eprintln!("cannot read {dir}: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mut modules: Vec<Module> = Vec::new();
    for f in universe
        .files
        .iter()
        .filter(|f| f.is_pending() && f.kind.is_code())
    {
        let Ok(bytes) = hunterkai_universe::read(f) else {
            continue;
        };
        let Ok(units) = hunterkai_parse::parse_file(f.kind, &bytes, config.max_depth) else {
            continue;
        };
        let module = match f.kind {
            FileKind::Source(Lang::Python) => units
                .first()
                .map(|u| hunterkai_python::lower(u, &bytes, &f.path)),
            _ => Some(hunterkai_javascript::lower(&units, &bytes, &f.path)),
        };
        modules.extend(module);
    }
    let specs = match hunterkai_engine::scan::builtin_specs() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("spec packs: {e}");
            return ExitCode::FAILURE;
        }
    };
    let analysed = inventory::analyse(
        &modules,
        specs,
        &FlowOptions::default(),
        &InventoryOptions::default(),
    );
    match analysed.and_then(|(_, build)| build) {
        Some(build) if text => {
            let q = inventory::store::query(
                "in-process",
                &[],
                &build.inventory,
                0,
                1000,
                1000,
                1_000_000,
            );
            println!("{}", q["text"].as_str().unwrap_or(""));
            ExitCode::SUCCESS
        }
        Some(build) => {
            let out = serde_json::json!({
                "inventory": build.inventory,
                "work": build.work,
                "capped": build.capped,
            });
            match serde_json::to_string_pretty(&out) {
                Ok(s) => {
                    println!("{s}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("{e}");
                    ExitCode::FAILURE
                }
            }
        }
        None => {
            eprintln!("the analysis failed");
            ExitCode::FAILURE
        }
    }
}

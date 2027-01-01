//! `hunterkai-engine`: the HunterKai engine binary (scan pipeline, CLI for CI, JSON-RPC sidecar).

use std::process::ExitCode;

fn main() -> ExitCode {
    // `worker` is started by the engine itself, never by people: it skips argument parsing.
    let mut args = std::env::args_os().skip(1);
    if let (Some(first), None) = (args.next(), args.next())
        && first == "worker"
    {
        return hunterkai_engine::worker::run();
    }
    hunterkai_engine::cli::main()
}

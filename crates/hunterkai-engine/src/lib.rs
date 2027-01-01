//! The HunterKai engine: the scan pipeline, its supervised analysis workers, the one-shot CLI
//! and the JSON-RPC sidecar.
//!
//! The engine never runs the code it scans and opens no network connection. Everything it
//! learns about a repository is read from the repository's bytes; everything it writes (findings,
//! coverage ledgers, reports, run state) it writes alone.
//!
//! * [`scan`] runs one scan end to end (`docs/engine-design.md`, section 1); [`diff`] reads a
//!   diff scan's change set and selects the findings that touch it (section 10).
//! * [`supervisor`], [`worker`], [`wire`] and [`files`] parse and lower files in worker
//!   processes, so that a file which aborts a grammar's C code costs one worker, never the scan.
//! * `setting_defaults` asks the other files what they give the settings that hold findings back.
//! * [`tiering`], [`records`] and [`trust`] turn flow candidates and misuse findings into finding
//!   records: tiers, occurrence ids, cone signatures, display ids and dispositions; [`callbacks`]
//!   tells the functions apart that have no name of their own.
//! * [`references`] finds the files that name a function a finding depends on.
//! * [`coverage`] assembles the coverage ledger, [`evidence`] the slices and judgements kept with
//!   a run, [`runs`] finds finished runs, [`reports`] renders them.
//! * [`serve`] and [`rpc`] implement the sidecar contract of `docs/rpc.md`; [`claims`] re-checks
//!   the claim atoms judges submit; [`explain`] renders explanations.
//! * [`graph`] keeps the call graph and check sites of a run, and [`graph_queries`] answers the
//!   graph queries an agent host asks over a finished scan (`expand`, `callers`, `guards`,
//!   `list_validated`).
//! * [`review`] writes, removes and lists the review records (dismissals and the baseline);
//!   [`verify`] writes each run's verify bundle and re-derives a bundle cold; [`test_scope`]
//!   decides which findings lie in test, fixture or example code.
//! * [`profile`] writes each scan's `profile.json`: wall time, CPU time and memory per stage of
//!   the scan and per sub-stage of the flow analysis.
//! * [`budgets`] holds a scan's memory budgets (the source it analyses and the values of the
//!   flow analysis's program) and the ledger rows of what they leave out.
//! * [`cli`] is the command line.

pub mod budgets;
pub mod cache;
pub mod callbacks;
pub mod claims;
pub mod cli;
pub mod codec;
pub mod coverage;
pub mod development;
pub mod diff;
pub mod evidence;
pub mod explain;
pub mod files;
pub mod graph;
pub mod graph_queries;
pub mod inline;
pub mod inventory;
pub mod packages;
pub mod parallel;
pub mod pool_size;
pub mod profile;
pub mod program_facts;
pub mod progress;
pub mod records;
pub mod redact;
pub mod references;
pub mod release;
pub mod reports;
pub mod review;
pub mod rpc;
pub mod runs;
pub mod scan;
pub mod seeds;
pub mod serve;
pub mod setting_defaults;
pub mod start_files;
pub mod supervisor;
pub mod test_data;
pub mod test_scope;
pub mod tiering;
pub mod trust;
pub mod verify;
pub mod wire;
pub mod worker;

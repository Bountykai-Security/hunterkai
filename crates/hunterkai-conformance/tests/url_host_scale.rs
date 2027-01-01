//! One URL object used thousands of times in one file. Where its request data lands is asked at
//! every sink, and all the answers together take a bounded time, however the uses are written.

use std::time::{Duration, Instant};

use hunterkai_conformance::pipeline;
use hunterkai_core::LangFamily;
use hunterkai_flow::{FlowOptions, FlowResult};
use hunterkai_specs::SpecSet;

/// Far more than these files take on a busy machine in a debug build, far less than they take
/// when every sink looks at every use again.
const MOST_TIME: Duration = Duration::from_secs(90);

/// The analysis of a URL object with request data in its path, and the lines after it.
fn analysed(uses: &str) -> FlowResult {
    let text = format!(
        r#"const {{ source }} = require("hunterkai_test");
const helpers = require("some-helpers");
const same = (url) => url;
const url = new URL("https://api.example.com/items/" + source());
{uses}"#
    );
    let specs = SpecSet::builtin_with_test_pack().expect("the built-in spec packs load");
    let started = Instant::now();
    let scan = pipeline::with_analysis_stack(|| {
        pipeline::scan_snippet(LangFamily::Js, &text, &specs, &FlowOptions::default())
    })
    .expect("the analysis thread runs");
    let taken = started.elapsed();
    assert!(taken < MOST_TIME, "the analysis took {taken:?}");
    scan.flow
}

/// The limits on landings that were reached.
fn landing_rows(r: &FlowResult) -> Vec<String> {
    let rows = r.capped.iter().filter(|c| c.bound.contains("landing"));
    rows.map(|c| format!("{}:{}", c.stage, c.bound)).collect()
}

#[test]
fn a_url_object_with_twenty_thousand_requests_is_placed_at_each() {
    let r = analysed(&"fetch(url);\n".repeat(20_000));
    assert_eq!(r.candidates.len(), 0);
    assert_eq!(landing_rows(&r), Vec::<String>::new());
}

#[test]
fn uses_that_take_too_many_steps_together_leave_the_whole_url() {
    for uses in [
        "helpers.log(url);\nfetch(url);\n",
        "fetch(same(url));\n",
        "fetch(url.href);\nhelpers.log(url);\n",
    ] {
        let r = analysed(&uses.repeat(4_000));
        assert!(!r.candidates.is_empty(), "{uses}");
        let rows = landing_rows(&r);
        assert!(
            rows.contains(&"coarser:sinks:max_landing_total_steps".to_string()),
            "{uses}: {rows:?}"
        );
    }
}

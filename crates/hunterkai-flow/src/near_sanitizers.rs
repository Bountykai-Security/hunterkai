//! The sanitizer calls near a candidate's path that concern its class.
//!
//! [`FlowCandidate::sanitizers_on_chop`](crate::FlowCandidate::sanitizers_on_chop) names the spec
//! atom of every sanitizer call that takes a value of the chop. It says nothing of the class: a
//! call that is safe against cross-site scripting stands there on the path of an open redirect
//! too, and the candidate's own sink does when an atom calls its result clean. Neither protects
//! from the candidate. [`ChopChecks::sanitizers`](crate::ChopChecks::sanitizers) holds the calls
//! that may: a sanitizer for the candidate's class, other than its sink. The list only describes
//! the candidate. It changes neither the candidate nor its tier.

use hunterkai_core::VulnClass;

use crate::calls::CallInfo;
use crate::program::Program;
use crate::result::{MAX_SANITIZER_CALLS, SanitizerCall};
use crate::witness::WitnessCtx;

/// The calls of a program whose results are clean for one class, by the values they take.
#[derive(Default)]
pub(crate) struct Protecting {
    /// (input node, call) of the calls that take one value, sorted and unique.
    one_input: Vec<(u32, u32)>,
    /// The same of the calls that take several, once for each.
    several_inputs: Vec<(u32, u32)>,
}

impl Protecting {
    pub(crate) fn of(prog: &Program<'_>, calls: &[CallInfo<'_>], class: VulnClass) -> Self {
        let mut protecting = Protecting::default();
        for (gc, info) in (0..prog.n_calls()).zip(calls) {
            if !info.sanitizers.iter().any(|s| s.classes.contains(&class)) {
                continue;
            }
            let call = prog.call(gc);
            let g = prog.call_fn[gc as usize];
            let mut inputs: Vec<u32> = call
                .receiver
                .into_iter()
                .chain(call.args.iter().map(|a| a.value))
                .filter_map(|v| prog.node(g, v))
                .collect();
            inputs.sort_unstable();
            inputs.dedup();
            let by_input = if inputs.len() == 1 {
                &mut protecting.one_input
            } else {
                &mut protecting.several_inputs
            };
            by_input.extend(inputs.into_iter().map(|n| (n, gc)));
        }
        protecting.one_input.sort_unstable();
        protecting.several_inputs.sort_unstable();
        protecting
    }

    /// Of the calls that take a value of `chop`, without `sink`, the call the candidate is
    /// reported at: the first [`MAX_SANITIZER_CALLS`] in program order, and how many more there
    /// are. `chop` names each value once.
    ///
    /// Thousands of these calls may take one value that reaches thousands of sinks. The calls
    /// past the first ones are only counted, so what a candidate holds of them stays small.
    pub(crate) fn near(&self, chop: &[u32], sink: Option<u32>) -> (Vec<u32>, u32) {
        // A call that takes several values of the chop counts once.
        let mut near: Vec<u32> = chop
            .iter()
            .flat_map(|&n| taking(&self.several_inputs, n))
            .map(|&(_, gc)| gc)
            .filter(|&gc| Some(gc) != sink)
            .collect();
        near.sort_unstable();
        near.dedup();
        let mut all = near.len();
        near.truncate(MAX_SANITIZER_CALLS);
        for &n in chop {
            let calls = taking(&self.one_input, n);
            let is_sink = sink.is_some_and(|gc| calls.binary_search(&(n, gc)).is_ok());
            all += calls.len() - usize::from(is_sink);
            let others = calls.iter().map(|&(_, gc)| gc);
            near.extend(
                others
                    .filter(|&gc| Some(gc) != sink)
                    .take(MAX_SANITIZER_CALLS),
            );
        }
        near.sort_unstable();
        near.truncate(MAX_SANITIZER_CALLS);
        near.shrink_to_fit();
        let omitted = all.saturating_sub(near.len());
        (near, u32::try_from(omitted).unwrap_or(u32::MAX))
    }
}

/// The part of a list of (input node, call), sorted, that is about `n`.
fn taking(by_input: &[(u32, u32)], n: u32) -> &[(u32, u32)] {
    let from = by_input.partition_point(|&(m, _)| m < n);
    let of_n = by_input.get(from..).unwrap_or_default();
    let count = of_n.partition_point(|&(m, _)| m == n);
    of_n.get(..count).unwrap_or_default()
}

/// The calls by name and place.
pub(crate) fn located(w: &WitnessCtx<'_, '_>, calls: &[u32]) -> Vec<SanitizerCall> {
    let prog = w.env.prog;
    calls
        .iter()
        .filter_map(|&gc| {
            let call = prog.call(gc);
            let result = prog.node(prog.call_fn[gc as usize], call.result)?;
            Some(SanitizerCall {
                callee: call.text.to_string(),
                location: w.location(result),
            })
        })
        .collect()
}

/// The sanitizer calls of two halves of one path, as [`ChopChecks`](crate::ChopChecks) keeps them.
pub(crate) fn joined(a: &crate::ChopChecks, b: &crate::ChopChecks) -> (Vec<SanitizerCall>, u32) {
    let mut calls: Vec<SanitizerCall> = a.sanitizers.iter().chain(&b.sanitizers).cloned().collect();
    calls.sort_by(|x, y| {
        let place = |c: &SanitizerCall| (c.location.span.start_byte, c.location.span.end_byte);
        (&x.location.path, place(x)).cmp(&(&y.location.path, place(y)))
    });
    calls.dedup();
    let omitted = calls.len().saturating_sub(MAX_SANITIZER_CALLS);
    calls.truncate(MAX_SANITIZER_CALLS);
    let omitted = u32::try_from(omitted)
        .unwrap_or(u32::MAX)
        .saturating_add(a.sanitizers_omitted)
        .saturating_add(b.sanitizers_omitted);
    (calls, omitted)
}

//! The patterns of the rule files, each compiled when it is first used.
//!
//! The rules hold several hundred patterns. Compiled, they are most of what an analysis worker
//! holds before its first file, and most of the time it takes to start. A scan needs a part of
//! them: Python code never asks for the names of a TypeScript rule. So a shipped pattern is
//! compiled when a rule first tests something with it. Clones, and equal patterns of a catalog,
//! share one compiled form.
//!
//! The shipped patterns are constants of this build: a test compiles all of them
//! ([`crate::rule_errors`]), so none can fail here. Any other rule file is checked as it is read
//! ([`Regex::new`]).

use std::ops::Deref;
use std::sync::{Arc, OnceLock};

/// Compiled size limit of one rule pattern.
const SIZE_LIMIT: usize = 4 << 20;

/// A pattern over text that is compiled when it is first used.
#[derive(Clone, Debug)]
pub(crate) struct Regex(Arc<Pattern>);

#[derive(Debug)]
struct Pattern {
    source: String,
    compiled: OnceLock<regex::Regex>,
}

impl Regex {
    /// A pattern known to compile.
    pub(crate) fn later(source: &str) -> Regex {
        Regex(Arc::new(Pattern {
            source: source.to_string(),
            compiled: OnceLock::new(),
        }))
    }

    /// The pattern, compiled now.
    pub(crate) fn new(source: &str) -> Result<Regex, regex::Error> {
        let compiled = compile(source)?;
        let pattern = Regex::later(source);
        let _ = pattern.0.compiled.set(compiled);
        Ok(pattern)
    }
}

fn compile(source: &str) -> Result<regex::Regex, regex::Error> {
    regex::RegexBuilder::new(source)
        .size_limit(SIZE_LIMIT)
        .build()
}

impl Deref for Regex {
    type Target = regex::Regex;

    fn deref(&self) -> &regex::Regex {
        self.0.compiled.get_or_init(|| {
            // A pattern that does not compile matches nothing.
            compile(&self.0.source)
                .or_else(|_| regex::Regex::new(r"[^\s\S]"))
                .expect("a constant pattern that compiles")
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pattern_is_compiled_once_and_when_it_is_first_used() {
        let a = Regex::later("^(iv|salt)$");
        let b = a.clone();
        assert!(a.0.compiled.get().is_none());
        assert!(b.is_match("salt") && !b.is_match("salts"));
        assert!(
            a.0.compiled.get().is_some(),
            "a clone shares the compiled form"
        );
        assert!(Regex::new("^a$").unwrap().0.compiled.get().is_some());
        assert!(Regex::new("(").is_err());
        assert!(Regex::new("(\\w{1000}){1000}").is_err(), "the size limit");
        assert!(!Regex::later("(").is_match("("));
    }
}

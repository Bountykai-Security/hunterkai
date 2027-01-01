//! What the answer of a library call, or a part of a value, says about the value.
//!
//! The flow analysis holds a finding back when the code tests the value before it goes on and
//! the engine cannot work the test out (see `deciding` in `hunterkai-flow`). To tell a test that
//! looks at what the value holds from one that only asks whether it is there, how long it is or
//! what type it has, it reads the `value_checks` rows: `x.startswith(p)` asks for a prefix,
//! `os.path.exists(x)` says nothing about the name, `urlparse(x).hostname` is the host of a URL,
//! `sys.exit()` never comes back.
//!
//! A row only ever says what a function does; what that means for a vulnerability class is the
//! engine's knowledge. A row clears nothing: a finding held back stays in every report.

use hunterkai_core::LangFamily;
use serde::{Deserialize, Serialize};

use crate::pattern::PatternError;
use crate::{ArgRef, OneOrMany, SpecSet, Table};

/// What a call or a part of a value says.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Says {
    /// True when the value starts with the other operand.
    Prefix,
    /// True when the value ends with the other operand.
    Suffix,
    /// True when the value holds the other operand: a text in a text, an element in a
    /// collection.
    Contains,
    /// True, or not nothing, when the value matches the pattern in the other operand. Without
    /// another operand the function's own fixed pattern (only digits).
    Pattern,
    /// True when all of the value matches the pattern for file names in the other operand: `*`
    /// stands for any text, also with slashes in it, `?` for one character, `[ab]` for one of
    /// these.
    NamePattern,
    /// Where the other operand starts in the value; -1 when it does not hold it.
    Position,
    /// How often the value holds the other operand.
    Count,
    /// True when the value is an absolute path.
    Absolute,
    /// True when the value has the type in the other operand.
    Type,
    /// True when the value is no number.
    NotNumber,
    /// How long the value is, or whether there is any of it: false, or zero, only for an empty
    /// value.
    Size,
    /// Nothing about the content: what type the value has, whether a file is there and of what
    /// kind it is, whether a text is written like a URL, whether it was counted or kept.
    Nothing,
    /// True when a signature is right, so whoever chose what it was made of has the key. The
    /// value is the signed data; `"*"` says that the function compares two codes, one of which was
    /// made of that data.
    Signature,
    /// The result is the host of a URL (with or without its port and scheme).
    Host,
    /// The result is, or has, the host the request itself was sent to. A browser names it; a
    /// link somebody is made to follow cannot choose it. The path of a header ends with the
    /// header's name in small letters (`flask.request.headers.host`), however the code reads it.
    OwnHost,
    /// The result is the scheme of a URL.
    Scheme,
    /// The result says what kind of file a name stands for, by its extension.
    Extension,
    /// The result says in which directory a path lies.
    Directory,
    /// The result is the last part of a path, without any directory.
    FileName,
    /// The result leads from one path to another, with every `..` in them resolved: it starts
    /// with `..` for a path outside.
    RelativePath,
    /// The result says what a path has in common with a directory as both are written: a `..`
    /// in the path stays what it is.
    WrittenDirectory,
    /// The result is the same text in another form (`str(x)`, `url.href`).
    SameText,
    /// The result is the same text in another letter case, or without the blanks around it: what
    /// a test finds in it was in the value.
    TidiedText,
    /// The result is the pattern the value spells, ready to match; flags may follow it.
    CompiledPattern,
    /// The function never returns: it ends the program, or always raises.
    NeverReturns,
    /// The result is always true: an exception, or an answer of a web framework.
    AlwaysTrue,
    /// A decorator: the function it gives back answers and raises as the one it gets does.
    SameFunction,
    /// A function called with another one: what it gives back runs that one with the same
    /// arguments, and answers later with what that one hands to its callback.
    RunsFunction,
}

/// How much of the value a pattern has to match for the answer to be true, whatever the pattern
/// itself says.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Covers {
    /// Its start: the pattern may match only the first characters.
    Start,
    /// All of it.
    Whole,
}

/// One row: calls (by callee path) or properties (`**.hostname`) and what they say.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValueCheck {
    pub id: String,
    #[serde(alias = "path")]
    pub paths: OneOrMany,
    pub says: Says,
    /// The operand the answer is about; the first argument when left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<ArgRef>,
    /// What it is compared with: the prefix, the element, the pattern, the type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub against: Option<ArgRef>,
    /// For a pattern: what it has to match. Any place in the value when left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub covers: Option<Covers>,
    /// For a function that runs the one it gets: the functions it runs in another way, with
    /// other arguments.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub except: Option<OneOrMany>,
    #[serde(default)]
    pub note: Option<String>,
}

impl ValueCheck {
    /// Whether the row names a function that gives back a way to run the function it gets.
    pub fn runs_function(&self) -> bool {
        self.says == Says::RunsFunction
    }
}

/// The rows of one language family, by path.
#[derive(Clone, Debug, Default)]
pub(crate) struct ValueCheckIndex {
    rows: Vec<ValueCheck>,
    table: Table,
    /// The rows by the paths they leave out (`except`).
    exceptions: Table,
}

impl ValueCheckIndex {
    /// Index the rows of one pack.
    pub(crate) fn add(&mut self, rows: &[ValueCheck]) -> Result<(), PatternError> {
        for r in rows {
            self.table.add(&r.paths.to_vec(), self.rows.len())?;
            if let Some(except) = &r.except {
                self.exceptions.add(&except.to_vec(), self.rows.len())?;
            }
            self.rows.push(r.clone());
        }
        Ok(())
    }

    /// The first row (by pack order) whose paths match.
    pub(crate) fn lookup(&self, path: &str) -> Option<&ValueCheck> {
        self.rows.get(self.first(path)?)
    }

    fn first(&self, path: &str) -> Option<usize> {
        self.table.lookup(path).into_iter().min()
    }
}

impl SpecSet {
    /// What the call with this callee path, or the property with this path (`?.hostname`), says
    /// about its value: the first row, by pack order, whose paths match.
    pub fn value_check(&self, f: LangFamily, path: &str) -> Option<&ValueCheck> {
        self.fam(f).value_checks.lookup(path)
    }

    /// Whether what a call of `wrapper` gives back runs `function`, the function the call gets,
    /// with the same arguments (`says: runs-function`).
    pub fn runs_function(&self, f: LangFamily, wrapper: &str, function: &str) -> bool {
        let checks = &self.fam(f).value_checks;
        let Some(row) = checks.first(wrapper) else {
            return false;
        };
        checks.rows.get(row).is_some_and(ValueCheck::runs_function)
            && !checks.exceptions.lookup(function).contains(&row)
    }
}

/// A row names its paths, and the operand a test compares the value with.
pub(crate) fn validate(r: &ValueCheck) -> Result<(), String> {
    if r.paths.to_vec().is_empty() {
        return Err(format!("value check `{}` has no paths", r.id));
    }
    let compares = matches!(
        r.says,
        Says::Prefix
            | Says::Suffix
            | Says::Contains
            | Says::NamePattern
            | Says::Position
            | Says::Count
            | Says::Type
    );
    if compares && r.against.is_none() {
        return Err(format!(
            "value check `{}` does not say what the value is compared with (`against`)",
            r.id
        ));
    }
    if r.except.is_some() && !r.runs_function() {
        return Err(format!(
            "value check `{}` runs no function, so it takes no `except`",
            r.id
        ));
    }
    if r.covers.is_some() && r.says != Says::Pattern {
        return Err(format!(
            "value check `{}` matches no pattern, so it takes no `covers`",
            r.id
        ));
    }
    if r.against.is_some() && !compares && r.says != Says::Pattern {
        return Err(format!(
            "value check `{}` compares its value with nothing, so it takes no `against`",
            r.id
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use hunterkai_core::LangFamily;

    use super::Says;
    use crate::{SpecSet, parse_pack};

    fn load(rows: &str) -> Result<SpecSet, String> {
        let pack = format!("pack: python/demo\nfamily: python\nversion: 1\nvalue_checks:\n{rows}");
        let p = parse_pack("demo.yaml", &pack).map_err(|e| e.to_string())?;
        SpecSet::new(vec![p]).map_err(|e| e.to_string())
    }

    #[test]
    fn rows_are_found_by_call_and_by_property() {
        let set = load(
            "  - {id: a, paths: ['**.startswith'], says: prefix, value: receiver, against: 0}\n  \
             - {id: b, paths: ['**.hostname'], says: host}\n",
        )
        .expect("the pack loads");
        let of = |path: &str| set.value_check(LangFamily::Python, path).map(|r| r.says);
        assert_eq!(of("web.args.get().startswith"), Some(Says::Prefix));
        assert_eq!(of("?.hostname"), Some(Says::Host));
        assert_eq!(of("?.name"), None);
        assert_eq!(set.value_check(LangFamily::Js, "?.hostname"), None);
    }

    #[test]
    fn a_comparison_names_both_operands_and_nothing_else_does() {
        for bad in [
            "  - {id: a, paths: ['**.startswith'], says: prefix, value: receiver}\n",
            "  - {id: a, paths: [fnmatch.fnmatch], says: name-pattern}\n",
            "  - {id: a, paths: [len], says: nothing, against: 1}\n",
            "  - {id: a, paths: [], says: nothing}\n",
            "  - {id: a, paths: [len], says: nothing, covers: whole}\n",
            "  - {id: a, paths: [len], says: nothing, except: [max]}\n",
            "  - {id: a, paths: [len], says: everything}\n",
        ] {
            assert!(load(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_shipped_rows_name_what_common_functions_say() {
        let set = SpecSet::builtin().expect("the packs load");
        let py = |path: &str| set.value_check(LangFamily::Python, path).map(|r| r.says);
        let js = |path: &str| set.value_check(LangFamily::Js, path).map(|r| r.says);
        assert_eq!(py("?.startswith"), Some(Says::Prefix));
        assert_eq!(py("re.match"), Some(Says::Pattern));
        assert_eq!(py("os.path.exists"), Some(Says::Nothing));
        assert_eq!(py("isinstance"), Some(Says::Type));
        assert_eq!(py("len"), Some(Says::Size));
        assert_eq!(py("hasattr"), Some(Says::Nothing));
        assert_eq!(py("os.path.relpath"), Some(Says::RelativePath));
        assert_eq!(py("os.path.commonpath"), Some(Says::WrittenDirectory));
        assert_eq!(py("?.strip"), Some(Says::TidiedText));
        assert_eq!(py("sys.exit"), Some(Says::NeverReturns));
        assert_eq!(py("flask.abort"), Some(Says::NeverReturns));
        assert_eq!(py("fnmatch.fnmatch"), Some(Says::NamePattern));
        assert_eq!(py("pathlib.Path.name"), Some(Says::FileName));
        assert_eq!(py("django.core.cache.cache.add"), Some(Says::Nothing));
        assert_eq!(py("redis.Redis().setnx"), Some(Says::Nothing));
        assert_eq!(py("hmac.compare_digest"), Some(Says::Signature));
        // Which of the kept values is asked for may be a list of allowed ones.
        assert_eq!(py("redis.Redis().sismember"), None);
        assert_eq!(py("ValueError"), Some(Says::AlwaysTrue));
        assert_eq!(py("flask.jsonify"), Some(Says::AlwaysTrue));
        assert_eq!(py("collections.OrderedDict"), None);
        assert_eq!(py("functools.lru_cache"), Some(Says::SameFunction));
        assert_eq!(py("functools.lru_cache()"), Some(Says::SameFunction));
        assert_eq!(py("contextlib.contextmanager"), None);
        assert_eq!(js("?.startsWith"), Some(Says::Prefix));
        assert_eq!(js("?.includes"), Some(Says::Contains));
        let own_entry = "Object.prototype.hasOwnProperty.call";
        assert_eq!(js(own_entry), Some(Says::Contains));
        assert_eq!(js("crypto.timingSafeEqual"), Some(Says::Signature));
        assert_eq!(js("fs.existsSync"), Some(Says::Nothing));
        assert_eq!(js("?.length"), Some(Says::Size));
        assert_eq!(js("isNaN"), Some(Says::NotNumber));
        // True for the value `NaN` only, which no text is.
        assert_eq!(js("Number.isNaN"), Some(Says::Nothing));
        assert_eq!(js("process.exit"), Some(Says::NeverReturns));
        assert_eq!(js("next/navigation.notFound"), Some(Says::NeverReturns));
        assert_eq!(js("validator.isURL"), Some(Says::Nothing));
        assert_eq!(js("validator/lib/isURL"), Some(Says::Nothing));
        assert_eq!(js("validator/lib/isAlphanumeric"), None);
        assert_eq!(js("?.every"), Some(Says::Nothing));
        assert_eq!(js("path.parse().base"), Some(Says::FileName));
        assert_eq!(js("redis.createClient().setNX"), Some(Says::Nothing));
        assert_eq!(js("util.promisify"), Some(Says::RunsFunction));
        assert_eq!(js("util.callbackify"), None);
        // One of these returned its error in an earlier version.
        assert_eq!(js("@sveltejs/kit.error"), None);
        assert_eq!(js("res.redirect"), None);
    }

    #[test]
    fn a_promisified_function_takes_the_arguments_of_the_function() {
        let set = SpecSet::builtin().expect("the packs load");
        let runs =
            |wrapper: &str, function: &str| set.runs_function(LangFamily::Js, wrapper, function);
        assert!(runs("util.promisify", "child_process.exec"));
        assert!(runs("util.promisify", "?.query"));
        // The timers have a promise form of their own, which takes the delay first.
        for timer in ["setTimeout", "globalThis.setTimeout", "timers.setImmediate"] {
            assert!(!runs("util.promisify", timer), "{timer}");
        }
        assert!(!runs("util.inspect", "child_process.exec"));
        // A decorator gives back the function itself; it is no function that runs another one.
        assert!(!set.runs_function(LangFamily::Python, "functools.lru_cache", "os.system"));
    }
}

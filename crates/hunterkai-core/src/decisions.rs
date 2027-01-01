//! Where the code of one file decides whether it goes on: its tests, and the code each outcome
//! of a test leads to.
//!
//! The syntax tree says which code stands in a branch and which statements leave a block; the
//! IR, which the flow analysis reads, holds values and no control flow. A worker process, the
//! only place a file is parsed in, writes down what the flow analysis needs of the first (the
//! misuse crate's `decisions`), and the flow analysis looks up which tests a step of a witness
//! stands behind. The table says nothing about what a test proves.
//!
//! Every place is a byte range of the file, the same the IR's spans hold, so a test finds its
//! values in the IR by its range.

use serde::{Deserialize, Serialize};

/// A half-open byte range, written as a pair.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
pub struct Place(pub u32, pub u32);

impl Place {
    /// True when `other` lies inside this range.
    pub fn holds(&self, other: Place) -> bool {
        self.0 <= other.0 && other.1 <= self.1
    }
}

/// A comparison of two operands, in either language.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Comparison {
    /// `==`, `===`, `is`.
    Equal,
    /// `!=`, `!==`, `is not`.
    NotEqual,
    /// `in`: an element of a collection, a key of a mapping, a text in a text.
    Member,
    /// `not in`.
    NotMember,
    Less,
    LessEqual,
    Greater,
    GreaterEqual,
}

/// Where a test stands and how it reads.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Site {
    pub at: Place,
    /// The line it starts on.
    pub line: u32,
    /// Its text on one line, cut when it is long. What stands in a longer string is left out, and
    /// the secrets found in the rest are masked. Repository data: escape before display.
    pub text: String,
    /// The part that is tested, when it is not the whole answer of the call at `at`:
    /// `urlparse(url).netloc` of `urlparse(url)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub part: Option<Place>,
    /// The code waits for the answer (`await`) before it reads anything of it: without that the
    /// test sees the promise or the coroutine of an `async` function, which is always true.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub awaited: bool,
    /// The test asks only whether there is an answer (`is not None`), so `False` and an empty
    /// text pass it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub there: bool,
}

/// One test, or a part of one. Parts are indices into [`Decisions::tests`] and come before the
/// test they belong to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Test {
    /// A condition no check can be read from.
    Other,
    Not(u32),
    /// Every part holds.
    All(Vec<u32>),
    /// At least one part holds.
    Any(Vec<u32>),
    /// Data is there: neither empty, nor zero, nor nothing. A plain name is no value of its own
    /// in the IR, so the data is given as an operand of the operator around it: the operator's
    /// range and the operand's number.
    Data(Place, u32),
    /// The truth of a call's answer, or of an entry looked up with a computed key, both also
    /// when the code compares them with nothing or with a boolean.
    Answer(Site),
    /// A call's answer, or a part of it, compared with an integer.
    Number(Comparison, i64, Site),
    /// Two operands compared, neither of them empty, a boolean or nothing.
    Compare(Comparison, Site),
}

/// Why code runs only on one outcome of a test.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Way {
    /// It stands in the branch, or is the operand, that outcome leads to.
    Branch,
    /// It stands after an `if` that left on the other outcome with `return`, `continue` or
    /// `break`.
    Left,
    /// It stands after an `if` that raised or threw on the other outcome.
    Raised,
    /// It stands after an `if` whose other branch ends with the call at this range: it runs
    /// only on this outcome when that call never returns.
    Called(Place),
}

/// Code that runs only when a test comes out one way. The range is empty when nothing follows
/// the `if` in the body of its function, and when nothing follows one that raises in its block.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reached {
    pub code: Place,
    /// Index into [`Decisions::tests`].
    pub test: u32,
    /// The outcome the code needs.
    pub wanted: bool,
    pub way: Way,
    /// The code is a statement list of its own function's body, so that a function that ends
    /// has passed the test (unless it returned before).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub body: bool,
}

/// An `if` statement behind which its branches come together again. A variable that holds
/// different values at the ends of the branches is a merge at the statement's range in the IR.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Merge {
    pub at: Place,
    /// The tests in the order they are tried. Branch `i` runs when test `i` holds and those
    /// before it do not; one more branch, the `else` or going past the statement, runs when
    /// none holds.
    pub tests: Vec<u32>,
    /// Per branch, in the same order: control never reaches its end.
    pub leaves: Vec<bool>,
}

/// An expression whose value is one of its operands: a conditional expression, `and`, `or`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Choice {
    pub at: Place,
    /// The operands, in the order the IR lists them.
    pub operands: Vec<Place>,
}

/// A call whose result nobody uses.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Statement {
    pub call: Site,
    /// The code that runs only when the call has come back: what follows it in its block, and
    /// what follows a `try` around it whose handlers all leave. An empty range at the end of a
    /// function's body when nothing follows it there.
    pub after: Vec<Place>,
    /// The call is awaited: a rejected promise or an exception of a coroutine stops the code
    /// after it only then.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub awaited: bool,
    /// It is a statement of its own function's body (see [`Reached::body`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub body: bool,
}

/// A place where a function gives back a value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Return {
    /// The `return` statement, or the expression an arrow function or a lambda is made of.
    pub at: Place,
    /// The truth of the value, as an index into [`Decisions::tests`]. The checks in it have no
    /// text of their own: a reader is shown the call of the function.
    pub test: u32,
}

/// The tests of one file (see the module docs). Lists are in source order.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decisions {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
    pub tests: Vec<Test>,
    pub reached: Vec<Reached>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub merges: Vec<Merge>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub choices: Vec<Choice>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub returns: Vec<Return>,
    /// The `return` statements without a value.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bare_returns: Vec<Place>,
    /// The functions, by their range, that never run past their last statement: every way
    /// through the body ends with a `return` or raises. Of any other function that is unknown.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub closed: Vec<Place>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub statements: Vec<Statement>,
    /// The loops: the code of each that runs again in every turn.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub loops: Vec<Place>,
    /// The file has more tests than one table holds, or reading them took too long; those that
    /// were not read are missing.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cut: bool,
}

impl Decisions {
    /// True when the table tells the flow analysis nothing: no code of the file runs only on one
    /// outcome of a test, and none of its functions gives back a value a caller may test.
    pub fn is_empty(&self) -> bool {
        self.reached.is_empty()
            && self.statements.is_empty()
            && self.returns.is_empty()
            && !self.cut
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_table_is_read_back_as_it_was_written() {
        let site = Site {
            at: Place(3, 9),
            line: 1,
            text: "ok(url)".into(),
            part: Some(Place(3, 14)),
            awaited: true,
            there: true,
        };
        let table = Decisions {
            path: "app.py".into(),
            tests: vec![
                Test::Other,
                Test::Answer(site.clone()),
                Test::Not(1),
                Test::Compare(Comparison::NotMember, site.clone()),
                Test::Number(Comparison::Less, -1, site.clone()),
                Test::Data(Place(1, 2), 0),
                Test::Any(vec![2, 3, 4, 5]),
            ],
            reached: vec![Reached {
                code: Place(12, 40),
                test: 6,
                wanted: false,
                way: Way::Called(Place(10, 11)),
                body: true,
            }],
            merges: vec![Merge {
                at: Place(0, 12),
                tests: vec![6],
                leaves: vec![true, false],
            }],
            choices: vec![Choice {
                at: Place(20, 30),
                operands: vec![Place(20, 22), Place(25, 30)],
            }],
            returns: vec![Return {
                at: Place(31, 39),
                test: 0,
            }],
            bare_returns: vec![Place(40, 46)],
            closed: vec![Place(0, 90)],
            statements: vec![Statement {
                call: site,
                after: vec![Place(9, 40)],
                awaited: false,
                body: true,
            }],
            loops: vec![Place(9, 40)],
            cut: false,
        };
        let text = serde_json::to_string(&table).expect("serialises");
        assert_eq!(
            serde_json::from_str::<Decisions>(&text).expect("parses"),
            table
        );
        assert!(!table.is_empty());
        assert!(Decisions::default().is_empty());
        let only_returns = Decisions {
            returns: table.returns.clone(),
            ..Decisions::default()
        };
        assert!(!only_returns.is_empty());
        assert!(Place(1, 5).holds(Place(1, 4)) && !Place(1, 5).holds(Place(0, 4)));
    }
}

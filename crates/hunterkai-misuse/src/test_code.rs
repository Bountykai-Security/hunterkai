//! Code for the tests that compare two ways of reading a unit: the snippets of every rule, and code
//! put together at random, the same on every run.

use hunterkai_core::Lang;

use crate::catalog::catalog;

pub(crate) const LANGS: [Lang; 4] = [Lang::Python, Lang::JavaScript, Lang::TypeScript, Lang::Tsx];

fn is_clean(lang: Lang, src: &str) -> bool {
    let parsed = hunterkai_parse::parse(lang, src.as_bytes(), 512).unwrap();
    !parsed.root().has_error()
}

/// The snippets of the rules that are code of this language.
pub(crate) fn snippets(lang: Lang) -> Vec<&'static str> {
    let rules = catalog().rules.iter();
    let snippets = rules.flat_map(|r| {
        let tests = &r.tests;
        let kept = tests.must_match.iter().chain(&tests.must_match_plausible);
        kept.chain(&tests.must_not_match)
    });
    let code = snippets.map(|s| s.code.as_str());
    code.filter(|src| is_clean(lang, src)).collect()
}

/// Statements put together at random from the constructs that the rules look for, those without
/// syntax errors.
pub(crate) fn generated(lang: Lang) -> Vec<String> {
    let python = lang == Lang::Python;
    let mut writer = Writer {
        state: 0x9e37_79b9_7f4a_7c15,
        comment: if python { "# c\n" } else { "/* c */" },
    };
    let mut out = Vec::new();
    for round in 0..1500 {
        let mut src = String::new();
        for _ in 0..=round % 4 {
            let (forms, leaves): (&[&str], &[&str]) = if python {
                (&PYTHON_FORMS, &PYTHON_LEAVES)
            } else {
                (&SCRIPT_FORMS, &SCRIPT_LEAVES)
            };
            let value = writer.fill(forms, leaves, 1 + round % 6);
            src.push_str(&match (python, writer.below(4)) {
                (true, 0) => format!("a['k', 'j'] = ({value})\n"),
                (true, 1) => format!("a.debug = b = ({value})\n"),
                (true, 2) => {
                    format!("class ProdA(B):\n    DEBUG = True\n    c = ({value})\n")
                }
                (true, _) => format!(
                    "@d({value})\ndef f(a, b='x', c: int = 'y'):\n    b = a\n    return b\n"
                ),
                (false, 0) => format!("a['k'] = ({value});\n"),
                (false, 1) => format!("const a = 'v', {{ b, c: d }} = ({value});\n"),
                (false, 2) => format!("a.b = c = ({value});\n"),
                (false, _) => {
                    format!("function f(a, b = ({value})) {{ var c = a; return c; }}\n")
                }
            });
        }
        if is_clean(lang, &src) {
            out.push(src);
        }
    }
    assert!(out.len() > 700, "{lang:?}: {} without errors", out.len());
    out
}

/// Random code from a grammar of a few constructs that the patterns look for, nested in each
/// other, with comments between the parts now and then.
struct Writer {
    state: u64,
    comment: &'static str,
}

impl Writer {
    fn below(&mut self, n: u64) -> u64 {
        self.state ^= self.state << 13;
        self.state ^= self.state >> 7;
        self.state ^= self.state << 17;
        self.state % n
    }

    fn fill(&mut self, forms: &[&str], leaves: &[&str], depth: u32) -> String {
        let form = if depth == 0 {
            leaves[self.below(leaves.len() as u64) as usize]
        } else {
            forms[self.below(forms.len() as u64) as usize]
        };
        let mut out = String::new();
        for c in form.chars() {
            match c {
                '$' => {
                    let depth = depth - 1 - u32::from(depth > 1 && self.below(3) == 0);
                    out.push_str(&self.fill(forms, leaves, depth));
                }
                '~' if self.below(40) == 0 => out.push_str(self.comment),
                '~' => {}
                other => out.push(other),
            }
        }
        out
    }
}

const PYTHON_FORMS: [&str; 16] = [
    "f($, $)",
    "f(~k=$, key=$)",
    "a.run($)",
    "$ == $ == $",
    "a == b == $",
    "(a == b == 'x' == 'y')",
    "{'k': $, a: $}",
    "[$, $]",
    "x[$, 'b']",
    "($).debug",
    "g($)($)",
    "f(~$, ~'x' 'y')",
    "(lambda k='v': $)",
    "($ if $ else $)",
    "f'{$}'",
    "(yield)",
];
const PYTHON_LEAVES: [&str; 8] = [
    "a",
    "'x'",
    "MODE_ECB",
    "1",
    "a.CERT_NONE",
    "True",
    "key",
    "''",
];
const SCRIPT_FORMS: [&str; 16] = [
    "f($, $)",
    "new RegExp($)",
    "f({ ~k: $, [k]: $, a, b })",
    "f([$, $], $)",
    "($ === $)",
    "('x' == a)",
    "(a !== `t`)",
    "{ a: { b: $, ~c: $ }, d }",
    "a[$]",
    "($).ECB",
    "f(~$, ~'x')",
    "((k = 'v') => $)",
    "($ ? $ : $)",
    "`t ${$}`",
    "(a = $)",
    "class { p = 'v'; q = $ }",
];
const SCRIPT_LEAVES: [&str; 8] = ["a", "'x'", "`y`", "1", "a.b", "/r/", "key", "''"];

//! GitHub Actions expressions (the text inside `${{ }}`): which context values can end up in an
//! expression's result.
//!
//! An expression pasted into a script is dangerous when attacker-controlled text can become part
//! of its value. This module follows the expression language's semantics, nothing broader:
//!
//! * comparisons (`==`, `!=`, `<`, `<=`, `>`, `>=`) and `!` produce booleans;
//! * `a && b` yields `b`, or `a` when `a` is falsy (an attacker string is falsy only when it is
//!   empty, which is harmless), so only its last operand counts;
//! * `a || b` yields either operand;
//! * a function call yields text from its arguments, unless the function is listed as safe in
//!   the rule data (functions that return booleans or hashes);
//! * a property access yields the value at its path. Paths are normalised to lower-case dotted
//!   form: `github['event'].commits[0].message` reads `github.event.commits.*.message`.
//!
//! Which paths are untrusted, and which functions are safe, is rule data.

/// Most tokens analysed in one expression.
const MAX_TOKENS: usize = 2048;
/// Deepest nesting of parentheses, calls and indexes analysed.
const MAX_DEPTH: usize = 64;
/// Most paths collected from one expression.
const MAX_PATHS: usize = 256;

/// The bounds that readings of expressions reached. The workflow rules write one capped row for
/// each kind reached in a file.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ExpressionBounds {
    /// An expression had more than [`MAX_TOKENS`] tokens.
    pub tokens: bool,
    /// An expression nested deeper than [`MAX_DEPTH`].
    pub depth: bool,
    /// An expression held more than [`MAX_PATHS`] paths or alternatives.
    pub paths: bool,
}

impl ExpressionBounds {
    /// The engine-written text of each bound reached, for capped rows.
    pub(crate) fn rows(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.tokens {
            out.push(format!(
                "a workflow expression longer than {MAX_TOKENS} tokens was read as the dotted \
                 paths it holds, or as one value with no condition"
            ));
        }
        if self.depth {
            out.push(format!(
                "a workflow expression nested deeper than {MAX_DEPTH} levels was read as the \
                 dotted paths it holds, or as one value with no condition"
            ));
        }
        if self.paths {
            out.push(format!(
                "a workflow expression with more than {MAX_PATHS} paths or alternatives was cut \
                 there, or read as one value with no condition"
            ));
        }
        out
    }
}

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Ident(String),
    Str(String),
    Num,
    Dot,
    Star,
    LBracket,
    RBracket,
    LParen,
    RParen,
    Comma,
    Not,
    And,
    Or,
    Cmp,
}

fn tokenize(s: &str, bounds: &mut ExpressionBounds) -> Option<Vec<Tok>> {
    let chars: Vec<char> = s.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        if out.len() > MAX_TOKENS {
            bounds.tokens = true;
            return None;
        }
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        match c {
            c if c.is_whitespace() => i += 1,
            '\'' => {
                let mut value = String::new();
                i += 1;
                loop {
                    let ch = *chars.get(i)?;
                    i += 1;
                    if ch == '\'' {
                        if chars.get(i) == Some(&'\'') {
                            value.push('\'');
                            i += 1;
                            continue;
                        }
                        break;
                    }
                    value.push(ch);
                }
                out.push(Tok::Str(value));
            }
            '.' => {
                out.push(Tok::Dot);
                i += 1;
            }
            '*' => {
                out.push(Tok::Star);
                i += 1;
            }
            '[' => {
                out.push(Tok::LBracket);
                i += 1;
            }
            ']' => {
                out.push(Tok::RBracket);
                i += 1;
            }
            '(' => {
                out.push(Tok::LParen);
                i += 1;
            }
            ')' => {
                out.push(Tok::RParen);
                i += 1;
            }
            ',' => {
                out.push(Tok::Comma);
                i += 1;
            }
            '!' if next == Some('=') => {
                out.push(Tok::Cmp);
                i += 2;
            }
            '!' => {
                out.push(Tok::Not);
                i += 1;
            }
            '=' if next == Some('=') => {
                out.push(Tok::Cmp);
                i += 2;
            }
            '<' | '>' => {
                out.push(Tok::Cmp);
                i += if next == Some('=') { 2 } else { 1 };
            }
            '&' if next == Some('&') => {
                out.push(Tok::And);
                i += 2;
            }
            '|' if next == Some('|') => {
                out.push(Tok::Or);
                i += 2;
            }
            c if c.is_ascii_digit() || (c == '-' && next.is_some_and(|n| n.is_ascii_digit())) => {
                i += 1;
                while chars
                    .get(i)
                    .is_some_and(|d| d.is_ascii_alphanumeric() || *d == '.')
                {
                    i += 1;
                }
                out.push(Tok::Num);
            }
            c if c.is_ascii_alphabetic() || c == '_' => {
                let start = i;
                while chars
                    .get(i)
                    .is_some_and(|d| d.is_ascii_alphanumeric() || *d == '_' || *d == '-')
                {
                    i += 1;
                }
                out.push(Tok::Ident(chars[start..i].iter().collect()));
            }
            _ => return None,
        }
    }
    Some(out)
}

struct Parser<'a> {
    toks: Vec<Tok>,
    pos: usize,
    depth: usize,
    /// The nesting went past [`MAX_DEPTH`].
    deep: bool,
    safe_functions: &'a [String],
}

impl Parser<'_> {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }

    fn next(&mut self) -> Option<Tok> {
        let t = self.toks.get(self.pos).cloned();
        self.pos += 1;
        t
    }

    fn eat(&mut self, t: &Tok) -> bool {
        if self.peek() == Some(t) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect(&mut self, t: &Tok) -> Option<()> {
        self.eat(t).then_some(())
    }

    fn enter(&mut self) -> Option<()> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            self.deep = true;
            return None;
        }
        Some(())
    }

    fn leave(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    /// `and ( '||' and )*`: any operand can be the result.
    fn or(&mut self) -> Option<Vec<String>> {
        self.enter()?;
        let mut out = self.and()?;
        while self.eat(&Tok::Or) {
            out.extend(self.and()?);
        }
        self.leave();
        Some(out)
    }

    /// `cmp ( '&&' cmp )*`: only the last operand can be a non-empty result.
    fn and(&mut self) -> Option<Vec<String>> {
        let mut out = self.cmp()?;
        while self.eat(&Tok::And) {
            out = self.cmp()?;
        }
        Some(out)
    }

    /// `unary ( cmp-op unary )*`: a comparison is a boolean.
    fn cmp(&mut self) -> Option<Vec<String>> {
        let out = self.unary()?;
        let mut boolean = false;
        while self.eat(&Tok::Cmp) {
            self.unary()?;
            boolean = true;
        }
        Some(if boolean { Vec::new() } else { out })
    }

    fn unary(&mut self) -> Option<Vec<String>> {
        if self.eat(&Tok::Not) {
            self.enter()?;
            self.unary()?;
            self.leave();
            return Some(Vec::new());
        }
        self.postfix()
    }

    /// A primary expression followed by property accesses and indexes.
    fn postfix(&mut self) -> Option<Vec<String>> {
        let (mut path, base) = match self.next()? {
            Tok::Str(_) | Tok::Num => (None, Vec::new()),
            Tok::Ident(name) if self.eat(&Tok::LParen) => {
                let args = self.call_args()?;
                let safe = self
                    .safe_functions
                    .iter()
                    .any(|f| f.eq_ignore_ascii_case(&name));
                (None, if safe { Vec::new() } else { args })
            }
            Tok::Ident(name) => {
                let lower = name.to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "true" | "false" | "null" | "nan" | "infinity"
                ) {
                    (None, Vec::new())
                } else {
                    (Some(lower), Vec::new())
                }
            }
            Tok::LParen => {
                let inner = self.or()?;
                self.expect(&Tok::RParen)?;
                (None, inner)
            }
            _ => return None,
        };
        loop {
            if self.eat(&Tok::Dot) {
                let seg = match self.next()? {
                    Tok::Ident(n) => n.to_ascii_lowercase(),
                    Tok::Star => "*".to_string(),
                    _ => return None,
                };
                if let Some(p) = path.as_mut() {
                    p.push('.');
                    p.push_str(&seg);
                }
            } else if self.eat(&Tok::LBracket) {
                let seg = match self.peek() {
                    Some(Tok::Str(s)) if !s.is_empty() && !s.contains(['.', '[', ']']) => {
                        s.to_ascii_lowercase()
                    }
                    _ => "*".to_string(),
                };
                if self.eat(&Tok::Star) {
                    // `[*]`: an object filter, like `.*`.
                } else {
                    // The index selects; its own value never becomes the result.
                    self.or()?;
                }
                self.expect(&Tok::RBracket)?;
                if let Some(p) = path.as_mut() {
                    p.push('.');
                    p.push_str(&seg);
                }
            } else {
                break;
            }
        }
        Some(match path {
            Some(p) => vec![p],
            // A member of a computed value (`fromJSON(x).y`) carries what the value carries.
            None => base,
        })
    }

    /// Arguments after `(`, through the closing `)`.
    fn call_args(&mut self) -> Option<Vec<String>> {
        self.enter()?;
        let mut out = Vec::new();
        if !self.eat(&Tok::RParen) {
            loop {
                out.extend(self.or()?);
                if self.eat(&Tok::Comma) {
                    continue;
                }
                self.expect(&Tok::RParen)?;
                break;
            }
        }
        self.leave();
        Some(out)
    }
}

/// The normalised context paths whose text can become part of `expr`'s value, or None when
/// the expression cannot be read (the caller then falls back to [`path_like`]). The bounds
/// reached are noted in `bounds`.
pub(crate) fn value_paths(
    expr: &str,
    safe_functions: &[String],
    bounds: &mut ExpressionBounds,
) -> Option<Vec<String>> {
    let toks = tokenize(expr, bounds)?;
    let mut p = Parser {
        toks,
        pos: 0,
        depth: 0,
        deep: false,
        safe_functions,
    };
    let out = p.or();
    bounds.depth |= p.deep;
    let mut out = out?;
    if p.pos != p.toks.len() {
        return None;
    }
    out.sort();
    out.dedup();
    if out.len() > MAX_PATHS {
        bounds.paths = true;
        out.truncate(MAX_PATHS);
    }
    Some(out)
}

/// The conditions `expr` requires: the operands of its top-level `&&` chain, as trimmed source
/// text, a parenthesised operand being split the same way. Each must be true for `expr` to be
/// true, since `&&` binds tighter than `||`. An expression whose top level is an `||` requires
/// none of its operands, so it gives no condition. None when the expression cannot be read.
///
/// A whole `if:` written as `${{ ... }}` is unwrapped first.
pub(crate) fn conjuncts(expr: &str, bounds: &mut ExpressionBounds) -> Option<Vec<String>> {
    let expr = unwrap_braces(expr.trim());
    value_paths(expr, &[], bounds)?;
    let mut out = Vec::new();
    split_conjuncts(expr, 0, &mut out, bounds)?;
    Some(out)
}

/// The values `expr` can yield, each with the conditions it requires: one entry per operand
/// of a top-level `||` (either can be the result), where an `&&` chain yields its last operand
/// and requires the earlier ones, split into conditions as [`conjuncts`] does. A parenthesised
/// operand is split the same way under the conditions already met. The value is trimmed
/// source text.
///
/// None when the expression cannot be read, nests deeper than [`MAX_DEPTH`] or has more than
/// [`MAX_PATHS`] alternatives: the caller then treats the whole text as one value with no
/// condition. A whole expression written as `${{ ... }}` is unwrapped first.
pub(crate) fn alternatives(
    expr: &str,
    bounds: &mut ExpressionBounds,
) -> Option<Vec<(Vec<String>, String)>> {
    let expr = unwrap_braces(expr.trim());
    value_paths(expr, &[], bounds)?;
    let mut out = Vec::new();
    split_alternatives(expr, &[], 0, &mut out, bounds)?;
    Some(out)
}

fn split_alternatives(
    expr: &str,
    conditions: &[String],
    depth: usize,
    out: &mut Vec<(Vec<String>, String)>,
    bounds: &mut ExpressionBounds,
) -> Option<()> {
    if depth > MAX_DEPTH {
        bounds.depth = true;
        return None;
    }
    let (operands, _) = split_on(expr, b'|')?;
    for operand in operands {
        let operand = operand.trim();
        if let Some(inner) = strip_outer_parens(operand) {
            split_alternatives(inner, conditions, depth + 1, out, bounds)?;
            continue;
        }
        let (parts, _) = split_on(operand, b'&')?;
        let (value, earlier) = parts.split_last()?;
        let mut required = conditions.to_vec();
        for part in earlier {
            split_conjuncts(part.trim(), depth + 1, &mut required, bounds)?;
        }
        let value = value.trim();
        match strip_outer_parens(value) {
            Some(inner) => split_alternatives(inner, &required, depth + 1, out, bounds)?,
            None if out.len() < MAX_PATHS => out.push((required, value.to_string())),
            None => {
                bounds.paths = true;
                return None;
            }
        }
    }
    Some(())
}

/// `${{ x }}` as `x`, when the braces wrap the whole text.
fn unwrap_braces(s: &str) -> &str {
    match s.strip_prefix("${{").and_then(|r| r.strip_suffix("}}")) {
        Some(inner) if !inner.contains("${{") && !inner.contains("}}") => inner.trim(),
        _ => s,
    }
}

fn split_conjuncts(
    expr: &str,
    depth: usize,
    out: &mut Vec<String>,
    bounds: &mut ExpressionBounds,
) -> Option<()> {
    if depth > MAX_DEPTH {
        bounds.depth = true;
        return None;
    }
    if out.len() > MAX_PATHS {
        bounds.paths = true;
        return None;
    }
    let (parts, has_or) = split_top_level(expr)?;
    if has_or {
        return Some(());
    }
    for part in parts {
        let part = part.trim();
        match strip_outer_parens(part) {
            Some(inner) => split_conjuncts(inner, depth + 1, out, bounds)?,
            None => out.push(part.to_string()),
        }
    }
    Some(())
}

/// The pieces of `expr` between top-level `&&` operators (outside parentheses, brackets and
/// strings), and whether a top-level `||` occurs. None for unbalanced text.
fn split_top_level(expr: &str) -> Option<(Vec<&str>, bool)> {
    split_on(expr, b'&')
}

/// The pieces of `expr` between top-level operators `op op` (`&&` for `b'&'`, `||` for
/// `b'|'`), outside parentheses, brackets and strings, and whether the other of the two
/// operators occurs at top level. None for unbalanced text.
fn split_on(expr: &str, op: u8) -> Option<(Vec<&str>, bool)> {
    let b = expr.as_bytes();
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0;
    let mut other = false;
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'\'' => {
                // A string: '' is an escaped quote.
                i += 1;
                loop {
                    match b.get(i)? {
                        b'\'' if b.get(i + 1) == Some(&b'\'') => i += 2,
                        b'\'' => break,
                        _ => i += 1,
                    }
                }
            }
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth = depth.checked_sub(1)?,
            c @ (b'&' | b'|') if depth == 0 && b.get(i + 1) == Some(&c) => {
                if c == op {
                    parts.push(expr.get(start..i)?);
                    start = i + 2;
                } else {
                    other = true;
                }
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }
    if depth != 0 {
        return None;
    }
    parts.push(expr.get(start..)?);
    Some((parts, other))
}

/// `(x)` as `x`, when the first parenthesis closes at the very end.
fn strip_outer_parens(s: &str) -> Option<&str> {
    let inner = s.strip_prefix('(')?.strip_suffix(')')?;
    // The parenthesis opened first must be the one closed last, so the inner text is balanced
    // (`(a) == (b)` is not wrapped).
    split_top_level(inner)?;
    Some(inner)
}

/// Every dotted path in `expr`, lower-cased: the fallback for expressions this module cannot
/// read. Over-approximates (it ignores comparisons), so a match still needs an untrusted path.
pub(crate) fn path_like(expr: &str, bounds: &mut ExpressionBounds) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut flush = |cur: &mut String, out: &mut Vec<String>| {
        let p = cur.trim_matches('.').to_string();
        if p.contains('.') {
            if out.len() < MAX_PATHS {
                out.push(p);
            } else {
                bounds.paths = true;
            }
        }
        cur.clear();
    };
    for c in expr.chars() {
        if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '*') {
            cur.push(c.to_ascii_lowercase());
        } else {
            flush(&mut cur, &mut out);
        }
    }
    flush(&mut cur, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn safe() -> Vec<String> {
        ["contains", "startsWith", "endsWith", "hashFiles"]
            .iter()
            .map(|s| s.to_string())
            .collect()
    }

    fn paths(e: &str) -> Vec<String> {
        value_paths(e, &safe(), &mut ExpressionBounds::default())
            .unwrap_or_else(|| panic!("unreadable: {e}"))
    }

    #[test]
    fn plain_paths_are_normalised() {
        assert_eq!(
            paths(" github.event.issue.title "),
            vec!["github.event.issue.title"]
        );
        assert_eq!(
            paths("github['event']['Issue'].TITLE"),
            vec!["github.event.issue.title"]
        );
        assert_eq!(
            paths("github.event.commits[0].message"),
            vec!["github.event.commits.*.message"]
        );
        assert_eq!(
            paths("github.event.pages.*.page_name"),
            vec!["github.event.pages.*.page_name"]
        );
        assert_eq!(
            paths("steps.my-step.outputs.value"),
            vec!["steps.my-step.outputs.value"]
        );
    }

    #[test]
    fn booleans_and_safe_functions_carry_nothing() {
        for e in [
            "github.event.issue.title == 'bug'",
            "!github.event.issue.title",
            "contains(github.event.issue.title, 'x')",
            "startsWith(github.head_ref, 'release/')",
            "hashFiles('**/package-lock.json')",
            "github.event.issue.title != '' && 'yes' || 'no'",
            "'literal'",
            "42",
            "true",
        ] {
            assert!(paths(e).is_empty(), "{e}");
        }
    }

    #[test]
    fn values_flow_through_or_and_and_calls() {
        assert_eq!(
            paths("github.head_ref || github.ref_name"),
            vec!["github.head_ref", "github.ref_name"]
        );
        assert_eq!(
            paths("github.event_name == 'issues' && github.event.issue.title"),
            vec!["github.event.issue.title"]
        );
        assert_eq!(
            paths("format('{0} {1}', github.event.issue.title, 'x')"),
            vec!["github.event.issue.title"]
        );
        assert_eq!(paths("toJSON(github)"), vec!["github"]);
        assert_eq!(
            paths("fromJSON(github.event.comment.body).name"),
            vec!["github.event.comment.body"]
        );
        assert_eq!(
            paths("join(github.event.commits.*.message, ', ')"),
            vec!["github.event.commits.*.message"]
        );
        assert_eq!(
            paths("(github.event.issue.body)"),
            vec!["github.event.issue.body"]
        );
    }

    #[test]
    fn unreadable_expressions_fall_back() {
        assert!(value_paths("github.event.issue.title +", &safe(), &mut none()).is_none());
        assert!(value_paths("a = b", &safe(), &mut none()).is_none());
        assert!(value_paths("'unclosed", &safe(), &mut none()).is_none());
        assert!(value_paths("f(a,", &safe(), &mut none()).is_none());
        assert_eq!(
            path_like("weird # github.event.issue.title ;", &mut none()),
            vec!["github.event.issue.title"]
        );
    }

    #[test]
    fn conjuncts_are_the_required_conditions() {
        let c = |e: &str| conjuncts(e, &mut none()).unwrap_or_else(|| panic!("unreadable: {e}"));
        assert_eq!(c("a == b"), vec!["a == b"]);
        assert_eq!(c("${{ a == b }}"), vec!["a == b"]);
        assert_eq!(c("a == b && !c"), vec!["a == b", "!c"]);
        assert_eq!(c("(a == b && c) && d"), vec!["a == b", "c", "d"]);
        assert_eq!(c("(a == b || c) && d"), vec!["d"]);
        assert!(c("a == b || c").is_empty());
        assert!(c("a == b && c || d").is_empty());
        assert_eq!(c("!(a && b)"), vec!["!(a && b)"]);
        assert_eq!(c("x == 'it''s && (' && y"), vec!["x == 'it''s && ('", "y"]);
        assert_eq!(
            c("contains(fromJSON('[\"a\",\"b\"]'), x) && y"),
            vec!["contains(fromJSON('[\"a\",\"b\"]'), x)", "y"]
        );
        assert_eq!(c("(a) && (b)"), vec!["a", "b"]);
        assert_eq!(c("(a) == (b)"), vec!["(a) == (b)"]);
        assert!(conjuncts("a == (b", &mut none()).is_none());
        assert!(conjuncts("a &&", &mut none()).is_none());
        assert!(conjuncts("'unclosed && x", &mut none()).is_none());
    }

    #[test]
    fn alternatives_pair_each_value_with_its_conditions() {
        let a = |e: &str| alternatives(e, &mut none()).unwrap_or_else(|| panic!("unreadable: {e}"));
        let alt = |c: &[&str], v: &str| {
            (
                c.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
                v.to_string(),
            )
        };
        assert_eq!(a("a.b"), vec![alt(&[], "a.b")]);
        assert_eq!(a("${{ a.b }}"), vec![alt(&[], "a.b")]);
        assert_eq!(a("a || b"), vec![alt(&[], "a"), alt(&[], "b")]);
        assert_eq!(
            a("g == r && a || b"),
            vec![alt(&["g == r"], "a"), alt(&[], "b")]
        );
        assert_eq!(a("g && h && a"), vec![alt(&["g", "h"], "a")]);
        assert_eq!(a("(g && h) && a"), vec![alt(&["g", "h"], "a")]);
        // A condition that is itself a choice requires nothing.
        assert_eq!(a("(g || h) && a"), vec![alt(&[], "a")]);
        assert_eq!(a("g && (a || b)"), vec![alt(&["g"], "a"), alt(&["g"], "b")]);
        assert_eq!(
            a("g && (h && a || b)"),
            vec![alt(&["g", "h"], "a"), alt(&["g"], "b")]
        );
        assert_eq!(a("(g && a) || b"), vec![alt(&["g"], "a"), alt(&[], "b")]);
        assert_eq!(a("!(g && a)"), vec![alt(&[], "!(g && a)")]);
        assert_eq!(a("x == 'a || b' && y"), vec![alt(&["x == 'a || b'"], "y")]);
        assert!(alternatives("a ||", &mut none()).is_none());
        assert!(alternatives("(a", &mut none()).is_none());
        assert!(alternatives("refs/pull/${{ a }}/merge", &mut none()).is_none());
        let some = vec!["a"; 200].join(" || ");
        let mut bounds = none();
        assert_eq!(alternatives(&some, &mut bounds).map(|v| v.len()), Some(200));
        assert_eq!(bounds, none());
        let many = vec!["a"; MAX_PATHS + 1].join(" || ");
        assert!(alternatives(&many, &mut bounds).is_none());
        assert!(bounds.paths && !bounds.depth && !bounds.tokens);
    }

    #[test]
    fn hostile_input_is_bounded() {
        let deep = format!("{}a{}", "(".repeat(5000), ")".repeat(5000));
        assert!(conjuncts(&deep, &mut none()).is_none());
        let long = "a && ".repeat(3000) + "a";
        let _ = conjuncts(&long, &mut none());
        let _ = alternatives(&long, &mut none());
        assert!(alternatives(&deep, &mut none()).is_none());
        let deep = format!("{}a{}", "(".repeat(10_000), ")".repeat(10_000));
        assert!(value_paths(&deep, &safe(), &mut none()).is_none());
        let long = "a || ".repeat(5000) + "a";
        assert!(value_paths(&long, &safe(), &mut none()).is_none());
        let calls = format!("{}x{}", "f(".repeat(500), ")".repeat(500));
        assert!(value_paths(&calls, &safe(), &mut none()).is_none());
        let _ = path_like(&"a.".repeat(100_000), &mut none());
    }

    fn none() -> ExpressionBounds {
        ExpressionBounds::default()
    }

    /// `a.b0 || a.b1 || ...`, `n` paths: two tokens per operator, one per path.
    fn choice(n: usize) -> String {
        (0..n)
            .map(|i| format!("github.event.p{i}"))
            .collect::<Vec<_>>()
            .join(" || ")
    }

    #[test]
    fn each_bound_reached_is_noted() {
        // Past the token bound the expression is read as its dotted paths.
        let mut bounds = none();
        let long = choice(MAX_TOKENS / 2 + 1);
        assert!(value_paths(&long, &safe(), &mut bounds).is_none());
        assert_eq!(
            bounds,
            ExpressionBounds {
                tokens: true,
                ..none()
            }
        );
        let mut below = none();
        assert!(value_paths(&choice(100), &safe(), &mut below).is_some());
        assert_eq!(below, none());
        // Past the depth bound.
        let mut bounds = none();
        let deep = format!(
            "{}a.b{}",
            "(".repeat(MAX_DEPTH + 1),
            ")".repeat(MAX_DEPTH + 1)
        );
        assert!(value_paths(&deep, &safe(), &mut bounds).is_none());
        assert_eq!(
            bounds,
            ExpressionBounds {
                depth: true,
                ..none()
            }
        );
        let mut below = none();
        let shallow = format!("{}a.b{}", "(".repeat(10), ")".repeat(10));
        assert_eq!(
            value_paths(&shallow, &safe(), &mut below),
            Some(vec!["a.b".into()])
        );
        assert_eq!(below, none());
        // Past the path bound the paths are cut there.
        let mut bounds = none();
        let read = value_paths(&choice(MAX_PATHS + 1), &safe(), &mut bounds);
        assert_eq!(read.map(|p| p.len()), Some(MAX_PATHS));
        assert_eq!(
            bounds,
            ExpressionBounds {
                paths: true,
                ..none()
            }
        );
        let mut bounds = none();
        assert_eq!(
            path_like(&choice(MAX_PATHS + 1), &mut bounds).len(),
            MAX_PATHS
        );
        assert!(bounds.paths);
        assert_eq!(bounds.rows().len(), 1);
    }
}

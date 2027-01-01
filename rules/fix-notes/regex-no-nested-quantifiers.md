# Remove nested quantifiers from regular expressions

**Applies to:** regex literal rules (`py.regex-redos`, `js.regex-redos`). CWE-1333.

## Why

Python's `re` module and JavaScript's regex engine backtrack. In a pattern such as `^(a+)+$`
the inner `a+` and the outer `+` can divide the same run of characters in exponentially many
ways. When the input almost matches (a long run of `a` followed by one `!`), the engine tries
every division before it fails. Thirty characters can take minutes, and while it runs, a
Node.js server handles no other request and a Python worker is stuck.

## Fix

Rewrite the pattern so that each character can be matched in only one way:

| Vulnerable | Equivalent without nesting |
|---|---|
| `^(a+)+$` | `^a+$` |
| `^(\w+\s?)+$` | `^\w+(\s\w+)*\s?$` |
| `^([a-z0-9]+)*@` | `^[a-z0-9]*@` |

Other options:

- Bound the input length before matching (for example reject inputs over a few hundred
  characters).
- Use an engine without backtracking for patterns that come from configuration: the `re2`
  bindings (`google-re2` in Python, `re2` in Node.js), or the `regex` module's
  possessive quantifiers and atomic groups (`(?>...)`, `a++`).

## When the finding does not apply

If the pattern only ever runs on short, trusted strings (for example values the code itself
produced), it cannot be abused. Still, prefer the rewritten form: it is usually simpler and
faster.

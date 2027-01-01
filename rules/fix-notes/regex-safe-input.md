# Escape input used in regular expressions

Applies to: regular-expression denial of service (CWE-1333).

## What is wrong

Data from outside the program is used as a regular-expression pattern, or a pattern with nested
or overlapping quantifiers runs on long input. Backtracking engines, including Python's `re` and
JavaScript's `RegExp`, can then take exponential time, so a single request keeps a worker busy
for minutes. A pattern from input also changes what the code matches.

## How to fix

- Escape input that should match literally (`re.escape`, or an escape helper in JavaScript).
- Do not accept patterns from users. If you must, compile them with a linear-time engine such as
  RE2 and limit the pattern length.
- Limit the length of input before matching, and avoid nested quantifiers such as `(a+)+` or
  `(\w|\d)*` in your own patterns.

## Python

```python
import re

import re2  # the google-re2 package: linear-time matching

matches = re.findall(re.escape(term), text)  # literal search

if len(pattern) > 200:
    raise ValueError("pattern too long")
compiled = re2.compile(pattern)
```

## JavaScript

```js
const escapeRegExp = (value) => value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const matcher = new RegExp(escapeRegExp(term), "i");

// user-supplied patterns: a linear-time engine
const RE2 = require("re2");
const compiled = new RE2(pattern);
```

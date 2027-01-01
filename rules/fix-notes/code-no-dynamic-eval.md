# Do not evaluate input as code

Applies to: code injection (CWE-94, CWE-95).

## What is wrong

Data from outside the program reaches a function that compiles or runs code: `eval`, `exec`,
`compile`, `new Function`, the `vm` module, `setTimeout` or `setInterval` with a string, or a
dynamic import of a module whose name comes from input. The attacker's text runs with the full
rights of the process, which usually means taking over the server or the user's session.

## How to fix

- Never evaluate input. Parse data with a data parser instead: JSON, or `ast.literal_eval` for
  Python literals (numbers, strings, lists, dicts).
- For calculations or filters, use a small purpose-built parser or a table of allowed
  operations keyed by the input.
- For plugins and handlers, map the input to a fixed allowlist of modules or functions; do not
  import or require a name taken from the request.
- Pass functions, not strings, to timers and callbacks.

## Python

```python
import ast
import importlib
import json
import operator

value = ast.literal_eval(text)  # literals only
settings = json.loads(body)

OPERATIONS = {"add": operator.add, "sub": operator.sub}
result = OPERATIONS[name](a, b)  # KeyError for anything not listed

EXPORTERS = {"csv": "exporters.csv_export", "pdf": "exporters.pdf_export"}
module = importlib.import_module(EXPORTERS[kind])
```

## JavaScript

```js
const settings = JSON.parse(body);

const operations = { add: (a, b) => a + b, sub: (a, b) => a - b };
if (!Object.hasOwn(operations, name)) throw new Error("unknown operation");
const result = operations[name](a, b);

setTimeout(refresh, 1000); // a function, never a string of code
```

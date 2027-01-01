# Never use input as a property name for writes

Applies to: prototype pollution (CWE-1321) and its Python analogue, attribute pollution.

## What is wrong

Data from outside the program chooses the property names that code writes to: a deep merge of a
JSON body, a "set by path" helper (`obj[a][b] = value`), or copying keys of a parsed object. In
JavaScript, the names `__proto__`, `constructor` and `prototype` reach `Object.prototype`, so the
write changes every object in the process: checks are bypassed, the service crashes, or a later
gadget turns it into code execution. In Python, `setattr(obj, name, value)` with an
attacker-chosen name overwrites attributes and methods in the same way.

## How to fix

- Do not use input as property names for writes. Copy known fields explicitly.
- In merge and path helpers, reject `__proto__`, `constructor` and `prototype` at every level,
  and only descend into own properties (`Object.hasOwn`).
- Keep dictionaries keyed by input in a `Map` or an object created with `Object.create(null)`.
- Validate request bodies with a schema that rejects unknown keys, and keep merge libraries up
  to date.

## Python

```python
ALLOWED_SETTINGS = {"theme", "language", "timezone"}


def apply_settings(settings: dict, changes: dict) -> None:
    for key, value in changes.items():
        if key not in ALLOWED_SETTINGS:
            raise ValueError(f"unknown setting {key!r}")
        settings[key] = value  # a dict entry, never setattr(obj, key, value)
```

## JavaScript

```js
const FORBIDDEN = new Set(["__proto__", "constructor", "prototype"]);

function setPath(target, dottedPath, value) {
  const keys = dottedPath.split(".");
  if (keys.some((key) => FORBIDDEN.has(key))) throw new Error("forbidden key");
  let node = target;
  for (const key of keys.slice(0, -1)) {
    if (!Object.hasOwn(node, key)) node[key] = Object.create(null);
    node = node[key];
  }
  node[keys[keys.length - 1]] = value;
}

const countsByName = new Map(); // dictionaries keyed by input
```

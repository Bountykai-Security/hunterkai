# Confine file paths to a base directory

Applies to: path traversal (CWE-22), including archive extraction ("zip slip").

## What is wrong

Data from outside the program becomes part of a file system path. Sequences such as `../`,
absolute paths, drive letters and symbolic links reach files outside the intended directory, so
the attacker can read secrets or overwrite code and configuration. Member names inside an
uploaded archive do the same when the archive is extracted.

## How to fix

- Prefer an identifier that you map to a stored file name (a database id) over a file name sent
  by the client.
- Otherwise reduce the input to a single file name (take its base name and reject empty, `.`
  and `..`) and join it to a fixed base directory.
- Resolve the final path and check that it is still inside the base directory. Compare resolved
  paths, not string prefixes (`/srv/data2` starts with `/srv/data`).
- Use the framework's helpers for serving files (`send_from_directory`, `safe_join`).
- Extract archives with a filter that refuses unsafe member names (Python's tarfile
  `filter="data"`), or check every member's resolved path before writing it.

## Python

```python
import tarfile
from pathlib import Path

BASE = Path("/srv/uploads").resolve()


def safe_path(name: str) -> Path:
    candidate = (BASE / name).resolve()
    if not candidate.is_relative_to(BASE):
        raise PermissionError("path escapes the upload directory")
    return candidate


with tarfile.open(archive_path) as archive:
    archive.extractall(BASE, filter="data")
```

## JavaScript

```js
const path = require("node:path");

const BASE = path.resolve("/srv/uploads");

function safePath(name) {
  const candidate = path.resolve(BASE, name);
  if (!candidate.startsWith(BASE + path.sep)) {
    throw new Error("path escapes the upload directory");
  }
  return candidate; // use fs.realpath as well when the directory may contain symbolic links
}
```

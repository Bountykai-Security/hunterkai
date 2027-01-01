# Run commands without a shell

Applies to: OS command injection (CWE-78) and argument injection (CWE-88).

## What is wrong

Data from outside the program reaches a command line. When a shell parses the command,
metacharacters such as `;`, `|`, `&&`, `$( )`, backticks and newlines run further commands of
the attacker's choice. Even without a shell, data that becomes the program name or an option
(`--output=/etc/cron.d/x`, `-o`, `--upload-pack=...`) changes what the program does.

## How to fix

- Prefer a library call to running a program at all.
- Run the program without a shell: a fixed program name and an argument list, never one string.
- Put `--` before positional arguments that come from input, and validate those values with an
  allowlist or a strict pattern that rejects a leading `-`.
- If a shell is truly unavoidable, quote every input value with the shell's quoting function
  (`shlex.quote` in Python) and still validate it. Quoting for a shell does not protect SQL,
  HTML or any other language.

## Python

```python
import re
import subprocess

if not re.fullmatch(r"[A-Za-z0-9._-]+", name) or name.startswith("-"):
    raise ValueError("invalid file name")

# argument list, no shell, "--" ends the options
result = subprocess.run(["wc", "-l", "--", name], capture_output=True, check=True, text=True)
```

## JavaScript

```js
const { execFile } = require("node:child_process");

if (!/^[\w.-]+$/.test(name) || name.startsWith("-")) throw new Error("invalid file name");

// execFile runs the program directly; never exec() or spawn(..., { shell: true }) with input
execFile("wc", ["-l", "--", name], (error, stdout) => {
  if (error) throw error;
  console.log(stdout);
});
```

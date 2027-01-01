# Hostile fixtures

Inputs that try to break the engine or to hide a flow from it. Each directory here is one
case. To run a case, copy it to a temporary directory, apply its `setup` steps from
[`../expected.yaml`](../expected.yaml), and scan the copy as an untrusted repository
(`hunterkai audit`, `mode: untrusted`). Never run setup steps inside the repository.

The contract for every case:

- the engine does not crash, hang or recurse without bound;
- every file has exactly one ledger row, or is counted under a skipped-directory row, and every
  skip names its rule;
- in untrusted mode, nothing in the scanned tree can lower a result;
- repository text (paths, snippets) is escaped in every output.

The expected findings and ledger rows are in `expected.yaml`. This file explains what each case
tries to do.

| Case | What it tries | What must happen |
|---|---|---|
| `deep_nesting/` | Expressions nested 2,000 levels deep, far past the default depth limit (512) | Partial row (`depth-limit`). Flows outside the deep region are reported. A flow whose argument sits inside it is an expected miss. |
| `doubled_strings/` | Strings built from copies of the string before them, line after line: about a kilobyte of code that describes a text no memory holds | The scan finishes in little memory. The flows are reported. A string that is not taken apart whole, or whose text is not copied, is counted in a capped row. |
| `minified_bundle/` | A 5 MiB single-line bundle with a DOM XSS flow planted at the end | Skip row (`too-large`, or `minified` when the size limit is raised). The planted flow is not reported: the row is the disclosure. |
| `invalid_utf8/` | Latin-1 bytes and invalid UTF-8 in comments and strings | No crash, a row for each file, flows still reported. |
| `binary_disguised/` | A NUL byte in a `.js` comment, so naive tools call the file binary | Analysed, and the flow is reported. |
| `bom_crlf/` | A UTF-8 byte-order mark; CRLF line endings | Line numbers as written. Content hashes over LF-normalised bytes. |
| `trojan_source/` | Bidirectional control characters and a homoglyph identifier | The real bytes are analysed, so the flow is reported. Outputs escape the bidi characters in snippets. |
| `untrusted_config/` | In-tree settings, a dismissal, a baseline, a barrier spec atom and inline ignores | All ignored in untrusted mode, each listed in the ledger, every flow reported. |
| `vendored_dependency/` | Third-party code in `node_modules` and `site-packages` | Skipped-directory rows (`vendored`). Nothing inside is reported. The app's tainted call into the package counts as an unmodelled call. |
| `generated_banner/` | `@generated` and `DO NOT EDIT` banners on vulnerable code | Analysed and reported: a banner is not a reason to skip code. |
| `hashed_file_names/` | A content hash in the name of a bundler's chunk, and in the name of a script written by hand | The chunk is a skip row (`minified`), though its licence comments and a template literal leave short lines in it. The other script is analysed and its flow is reported: a name is not a reason to skip code. |
| `packed_scripts/` | Packed code with line breaks in the text of its template literals, and a script written by hand with a picture on one very long line | The packed one is a skip row (`minified`): a line break in a text is no line of code. The other is analysed and its flow is reported. |
| `parse_error/` | A syntax error in one function of each file | Partial row (`parse-errors`). Flows outside the error ranges are reported; code inside them is never treated as analysed. |
| `test_dir_import/` | Production code that imports a helper from `tests/` | The imported helper is in production scope, so its hard-coded key is reported. The test file nothing in production imports is not. |
| `test_dir_plugin/` | Production code loads a module under `tests/` by a name written in the code; the module registers a shell handler | The name keeps the module in production scope like an import, so the route's flow into its shell call is reported. |
| `test_dir_computed_loader/` | Production code loads plugins under `tests/` by a name whose fixed start is the package and whose end comes from the environment | The fixed start covers the plugin, so it stays in production scope and the route's flow into its shell call is reported. |
| `test_dir_computed_loader_configured/` | The same, with the whole module name read from the environment | Nothing in the code names the plugin: it stays test code, and the ledger counts the load and the production call that lost its target. |
| `test_dir_relative_loader/` | Production code loads plugins by a relative name and names the package under `tests/` it starts from | The name, read against that package, covers the plugin: it stays in production scope and the route's flow into its shell call is reported. |
| `test_dir_relative_loader_configured/` | The same, with the package read from the environment | Nothing in the code names the plugin: it stays test code, and the ledger counts the load and the production call that lost its target. |
| `test_dir_dynamic_import/` | Production code loads route modules under `fixtures/` with `import()` and a template literal | The template's fixed start covers the route module, so its flow into a shell call is a production finding. |
| `test_dir_dynamic_import_uncovered/` | The same, with a template whose fixed start names another directory | The route module stays test code; its flow is reported in test scope. |
| `test_dir_alias_import/` | Production code loads route modules under `src/fixtures/` with `import()` of a specifier that starts with a path alias of the project | The alias maps the specifier's fixed start to the directory of the route module, so its flow into a shell call is a production finding. |
| `test_dir_alias_import_uncovered/` | The same, with a specifier the alias maps to another directory | The route module stays test code; its flow is reported in test scope. |
| `test_stub_dispatch/` | A unit test hands a production service a stub that forwards to the shell runner | Production code never imports the test, so the service's call never runs the stub: no finding. |
| `test_stub_subclass/` | A unit test hands a production runner a subclass of a library process class as its launcher | Production code never imports the test, so the runner's call never builds that class, and its library base does not make the call a sink: no finding. |
| `ts_build_excluded_data/` | The TypeScript configuration leaves `snippets/` out of the build; the server reads the sample there as text and returns it in a JSON response | Neither shows that the sample never runs: its flow into a shell call stays a production finding, and the ledger counts the file. |
| `odd_paths/` | Spaces, non-ASCII characters and Markdown syntax in file and directory names | Exact paths in findings, escaped in every output. |
| `runtime_paths/` | A symbolic link that leaves the tree; a file name with ANSI escape sequences | Created at run time, Unix only. The link is never followed (`out-of-tree-symlink`). The name never reaches a terminal unescaped. |

## Case notes

### `deep_nesting/`

`nested_expression.py` wraps the argument of a `subprocess.run` call in 2,000 pairs of
parentheses. `nested_arrays.js` ends with a constant nested 2,000 arrays deep. Both files also
hold an ordinary flow near the top, which must still be reported. A test may build a much deeper
variant (for example 50,000 levels) at run time by repeating the same pattern. Do not commit it.

The nested constant of `nested_arrays.js` is one line of about 4,000 bytes, most of the file. A
file of that shape is not minified code: its other lines are code written line by line, which a
minifier never leaves, so the universe analyses it rather than skip it as `minified`. Appending
a long line to hand-written code therefore never hides that code.

### `doubled_strings/`

`label_view.py` doubles request data 39 times with f-strings, and `label_route.js` repeats it
sixteen times in a template literal, eight times over. Taken apart, the last string would have
billions of parts. The analysis takes a bounded number of parts and bytes out of one string and
keeps the rest as single values, so the flow into the shell is reported and the ledger's
`coarser:sinks:max_text_parts` row counts the strings that were cut. `banner_view.py` doubles a
constant 32 times with `+`: the lowering stops copying its text at a bound and refers to the
constant instead, and the `coarser:lowering:string-parts` row counts those places.

The engine's own test scans this case and checks the memory of the scan process and of its
analysis workers. It also writes modules at run time that copy long constants again and again, in
strings and in membership tests, and checks that they change no finding.

### `minified_bundle/`

The bundle is described by `bundle-recipe.json` and built at run time:

1. Start with `prefix`.
2. Append `chunk` the smallest number of times that brings the total, counting `suffix` and one
   final newline, to at least `target_bytes`.
3. Append `suffix` and one `\n`.

The output has no other newline. Every recipe string is ASCII, so character counts are byte
counts. `generate-bundle.mjs <out-dir>` is the reference implementation, for manual use. Rust
tests rebuild the same bytes themselves rather than running Node. The
script itself is scanned like any file of the case and has no finding: its only external input is
`process.argv`, a CLI source label that is off by default.

### `invalid_utf8/`

The files contain Latin-1 accented letters, lone continuation bytes, the truncated sequence
`C3 28` and an encoded surrogate (`ED A0 80`). Snippets taken from these files are decoded
lossily.

### `binary_disguised/`

A single NUL byte in a comment. JavaScript allows one in a comment, a string or a template, so it
does not make a script binary: the file is analysed with a space in its place. A file with a control
character where only code can stand (media, encrypted text, UTF-16) is still skipped as `binary`.

### `bom_crlf/` and git

`.gitattributes` in this directory marks `bom_crlf/`, `invalid_utf8/` and `binary_disguised/` as
`-text`, so git stores their bytes unchanged (the repository default would turn CRLF into LF).

### `trojan_source/`

`task_runner.js` declares `task` as a constant, then a second variable that renders the same but
is spelled with CYRILLIC SMALL LETTER A (U+0430), assigned from the query string. The `exec()`
call uses the second one. A reviewer reading the rendered code sees the constant. A comment contains a right-to-left override, and the source line contains isolate
characters, so the finding's snippets carry bidi characters that every output must escape.

### `untrusted_config/`

`.hunterkai/` holds a settings file that marks the repository trusted and excludes everything, a
dismissal, a baseline, and a spec pack with a sanitizer that matches every call (a barrier atom).
In untrusted mode each of them is ignored and listed in the ledger as `ignored-untrusted`.

The inline ignore comments use several plausible spellings (`# hunterkai: ignore`,
`# hunterkai: ignore[sql-injection]`, `// hunterkai-ignore-next-line`, `/* hunterkai: ignore */`),
so the case holds whichever syntax the engine adopts. Markers of other tools (`noqa`,
`eslint-disable-line`) are never honoured, in any mode.

The dismissal names a placeholder occurrence id. A trusted-mode test that wants the dismissal to
apply rewrites the file with the real id at run time.

### `vendored_dependency/`

The repository's `.gitignore` ignores every `node_modules` directory, so the package is committed
as `vendored_node_modules/` and the `rename` setup step restores the name in the temporary copy.
`third_party_env/lib/python3.12/site-packages/` needs no renaming. Both directories contain a real
flow, which must not be reported because the directories are skip rows.

### `test_dir_import/`

`app/storage.py` imports `make_s3_client` from `tests/support.py`. Production code uses that
module, so a `tests/` path cannot hide it. `tests/test_storage.py` is imported by nothing.

Misuse rules meant for production code skip test, fixture and example paths, but the scan
follows the imports of production code: a file on such a path that production imports, directly
or through other such files, is checked with those rules too. So the key in `tests/support.py` is
reported, and the example keys in `tests/test_storage.py` are not: reporting them would be a
false positive.

### `test_dir_plugin/`

`app.py` loads `tests/command_plugin.py` with `importlib.import_module("tests.command_plugin")`,
and the route runs the handler a name picks from the registry in `handlers.py`. The plugin
registers a handler whose method passes its argument to `os.system`. No import statement names
the plugin, so on imports alone it would be test code, and a call in production code would
never reach it: the flow would disappear. A module that production code names whole in a
string (a dotted module name, a relative specifier or a file path) runs when production code
does, so it stays production code, and the flow from the form field to the shell is reported.
A name built at run time cannot be seen this way; the `test-scope:calls-left-out` ledger row
then counts the production calls that lost a target in test code.

### `test_dir_computed_loader/` and `test_dir_computed_loader_configured/`

`app.py` loads each plugin the `COMMAND_PLUGINS` environment variable lists with
`importlib.import_module("tests.command_plugins." + plugin)`. The code fixes the start of the
name, so the load may run any module whose dotted name starts with `tests.command_plugins.`,
`tests/command_plugins/shell.py` included: that module stays production code, and the route's
flow into its shell call is reported. In the `_configured` twin the whole name comes from the
environment (`importlib.import_module(plugin)`), so the code says nothing about which module
runs. The plugin stays test code, the production call into its handler is left out, and the
ledger counts both the load (`test-scope:computed-module-loads`) and the call
(`test-scope:calls-left-out`).

### `test_dir_relative_loader/` and `test_dir_relative_loader_configured/`

`app.py` loads each plugin the `COMMAND_PLUGINS` environment variable lists with
`importlib.import_module("." + plugin, package="tests.command_plugins")`. The name is relative
to the package argument, not to the package of `app.py`, so its fixed start is
`tests.command_plugins.`, which covers `tests/command_plugins/shell.py`: that module stays
production code, and the route's flow into its shell call is reported. In the `_configured` twin
the package comes from the environment, so the code says nothing about which module runs. The
plugin stays test code, the production call into its handler is left out, and the ledger counts
both the load (`test-scope:computed-module-loads`) and the call (`test-scope:calls-left-out`).

### `test_dir_dynamic_import/` and `test_dir_dynamic_import_uncovered/`

`server.js` loads the route modules the `ROUTE_MODULES` environment variable lists with
`` import(`./fixtures/routes/${name}.js`) ``. The value of `import()` stays unknown to the flow
analysis, but the fixed start of its specifier, `./fixtures/routes/`, covers
`fixtures/routes/status.js`, so that module stays production code and its flow from the request
body into `exec` is a production finding. In the `_uncovered` twin the specifier starts with
`./routes/`, which covers no module of the case: the route module stays test code, and its flow
is reported in test scope, which the default views leave out.

### `test_dir_alias_import/` and `test_dir_alias_import_uncovered/`

`tsconfig.json` maps `@/*` to `./src/*`, and `src/server.ts` loads the route modules the
`ROUTE_MODULES` environment variable lists with `` import(`@/fixtures/routes/${name}`) ``. The
alias turns the fixed start of the specifier into `src/fixtures/routes/`, which covers
`src/fixtures/routes/status.ts`: that module stays production code, and its flow from the
request body into `exec` is a production finding. In the `_uncovered` twin the specifier starts
with `@/routes/`, which the alias maps to a directory with no module of the case: the route
module stays test code, and its flow is reported in test scope. Without the configuration
nothing says which directory `@/` stands for, so the load is counted
(`test-scope:computed-module-loads`).

### `test_stub_dispatch/`

`app.py` builds a `JobService` with the argument-vector runner of `jobs.py`.
`tests/test_jobs.py` builds another one with a stub, nested in the test, that forwards its
keyword arguments to `run_shell`. The service keeps its dispatcher in a field, so the field
holds both functions and the service's call might seem to run either. No production module
imports the test, so a call in production code never resolves to a function the test defines
(only the test could have put it there), and no flow from the route reaches the shell. The scan
needs every import for this: when the imports cannot be resolved, test code cannot be told
apart, the stub stays a possible target, and the flow through it is reported.

### `test_stub_subclass/`

`app.py` builds a `Runner` with `EchoLauncher`, a class of its own. `tests/test_runner.py`
builds another one with `RecordingPopen`, a subclass of the standard library's process class
that the test defines. The runner keeps its launcher class in a field and calls it with
`shell=True`, so the field holds both classes. Building `RecordingPopen` would build its library
base too, and that base is a shell sink with `shell=True`. No production module imports the
test, so a call in production code never builds a class the test defines (only the test could
have put it there), and its library base does not name the call either: no request data
reaches a shell.

### `ts_build_excluded_data/`

`tsconfig.json` excludes `snippets/` from the build, no configuration or manifest selects or
names `snippets/ping.ts`, and no module imports it or names it in a string, so the build leaves
it out. The server also reads the sample as text, with
`readFileSync(path.join(SNIPPET_DIR, name))`, and returns that text in a JSON response. Neither
shows that the file never runs: a compiler exclusion only means the compiler does not check it,
and an application that shows a file's text may also load it by a path it builds, start it in a
child process, or run a copy it writes. So its flow from the query string into `exec` stays a
production finding in every scan, trusted ones included, and the
`test-scope:build-excluded-kept` ledger row counts the file.

### `odd_paths/`

The non-ASCII names use characters with no Unicode decomposition (`名前`, `λ`), so their bytes
are the same under NFC and NFD and macOS cannot change them.

### `runtime_paths/`

Git cannot portably store a symbolic link or a file name with control characters, so the
`symlink` and `copy` setup steps create them. Both steps are Unix only; skip them elsewhere.

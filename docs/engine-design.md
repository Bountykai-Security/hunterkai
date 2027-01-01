# HunterKai engine design

This document describes how the engine works and how its parts fit together. It is the
reference for contributors. The shared contracts live in code: `hunterkai-core` (records, ledger,
tiers, claim atoms), `hunterkai-ir` (the IR) and `hunterkai-specs` (spec packs and API-path
patterns). If this document and those crates disagree, the crates win; fix the document.

Read [`AGENTS.md`](../AGENTS.md) first. Its rule 1 is central: **the engine is generic**. All
library and framework knowledge is spec-pack data, and nothing is tuned to one application.

## 1. One scan

```
universe ─▶ parse ─▶ lower ─▶ bind ─▶ taint ─┐
                │                           ├─▶ tier ─▶ records + ledger ─▶ outputs
                └────────▶ misuse rules ────┘
```

1. **Universe** (`hunterkai-universe`) lists every file under the root and gives each exactly one
   ledger row: analysed, partial, crashed, capped, skipped by a named rule, or present but not
   analysed (section 12 lists the planned languages, which are present but not analysed). Hashes are BLAKE3 of LF-normalised bytes. Nothing is dropped silently. The files
   inside skipped directories (installed dependencies hold most of a large checkout's files) are
   counted, never read, one subtree per task on a thread pool, and merged in walk order, so the
   universe is the one a single thread gives. The files are read, sniffed and hashed on a pool
   of `hunterkai_universe::read_threads` threads: the scan's `--threads` when it is given (a
   scan told to use few threads never reads with more), one per core otherwise, and one for a
   tree of fewer than 256 files; the results keep the walk's order, and `timings.json` records
   the count as `io_threads`.
   When the root is the top of a Git working tree, Git's listing of the repository's index
   guides the walk (`hunterkai_universe::listing`): `git ls-files --cached` tells which paths the
   repository tracks. No ignore rule applies to a tracked file, so a change that adds a file
   together with a rule that ignores it hides nothing. A directory skipped as a whole that holds
   no tracked path and that Git would list no untracked file in either (the repository's `.git`,
   or a directory the ignore files, as the walk reads them, ignore as a whole: installed
   dependencies, build output) is one row marked `uncounted`, never listed. A directory inside
   another repository found in the tree is always counted. Every other row is the walk's own. The
   rows depend on the tree, its ignore files and its index alone, and the ledger's universe is
   `git`. Git runs through the scrubbed runner of the diff scans on copies: HunterKai reads the
   index (and the shared part of a split index), each only as a regular file inside `.git` within
   a size cap, into a repository of its own that is also Git's working directory, so Git reads
   none of the repository's configuration and no path of its working tree, and never probes for
   nested repositories. Nothing is ever read because the index or Git's output names it.
   When the root is not such a tree (no `.git` directory with an index, or a `.git` file pointing
   elsewhere), or Git fails or reaches a bound (missing, older than 2.32, a sparse index, a
   deadline, an output or index cap), the walk runs alone and a `universe:git:<reason>` ledger row
   says why; a failure or a bound is also logged. Nothing then says which ignored files belong to
   the repository, and nothing does inside another repository found in the tree. There a trusted
   scan applies the ignore rules, and an untrusted scan analyses every source file they match and
   leaves out only the other files. The reports name the source files (a script without an extension
   by its `#!` line) and the folders that ignore rules left out.
   The CLI names the Git program it finds on the user's search path in every `scan` and `verify`
   (`docs/rpc.md`, section 3.2), since the engine's minimal environment does not find it; a verify
   bundle records how its universe was listed, and `verify` lists it the same way.
   A file with a NUL byte in its first 8 KiB is `binary`. JavaScript allows one in a comment, a
   string or a template, so source code is `binary` only when a control character stands before
   the first character that can open one of those, as in media files and UTF-16 text.
   JavaScript on a few very long lines is `minified`. The lines are read as the language reads them:
   a line break in the text of a template literal is text, and a picture or a table on one long line
   does not hide the code written line by line beside it. Between two licence comments that a
   minifier keeps, a short line of code is allowed. The output of a JavaScript bundler can have more
   short lines, beside other comments. It is `minified` when three signs agree: the file carries a
   content hash in its name, it holds the code with which webpack, Parcel or Vite loads what it made
   (`self.webpackChunkshop=self.webpackChunkshop||[]`), and its bytes are on long lines, with a line
   break only where a minifier leaves one. A file name with a hash in it hides nothing on its own.
   Nor does a folder called `vendor`, or a `package.json` or a version beside a script: a copy of a
   published package among a project's own static files is analysed like the project's own code.
   The code of a `minified` file stays unread, but its text is searched for keys of known formats
   (`secret.*`): such a key opens the same service wherever it stands. The file keeps its row. All
   such scripts together may have `max_source_bytes`: one that does not fit after those before it in
   path order is not searched. No row says so yet, nor that the search of one ended at another
   bound, such as the most findings of a file.
2. **Parse** (`hunterkai-parse`) runs tree-sitter (Python, JavaScript, TypeScript, TSX). It extracts
   `<script>` blocks from Vue and Svelte files, finds the raw-HTML bindings of their markup
   (section 3, component templates), and records ERROR/MISSING ranges and depth-limit cut-offs
   as partial ranges. A NUL byte is read as a space; in Python the rest of its line is too, because
   Python 3.11 and earlier leave it out when they run a script. A carriage return that no line feed
   follows ends a line of a Python file, as in Python, and counts as one in every line number.
   The grammars leave an error in three forms of correct code: a bare `&` in JSX text or in a string
   of a JSX tag, type arguments before a template, and type arguments with an import type before a
   call. A JavaScript or TypeScript file or `<script>` block whose parse has an error is parsed once
   more, from a copy of the text in which these forms are other characters and every position is the
   same. That tree is taken only when it has no error at all, shows a call at each place where type
   arguments stood, and has no call in a type, which TypeScript does not have. The character for a
   `&` is an error in code, so no operator is read as something else. Names, strings, snippets and
   digests still come from the text of the file. What neither parse reads stays a partial range.
   Code that parses without an error is parsed once, and there the grammar takes some calls for
   something else: `` tag<Row>`...` `` and `load<typeof import("./a")>("b")` for two comparisons
   each, and a bracket in the line after `a as typeof b` for a part of the type. The analysis misses
   such a call, and the file does not count as read in part.
3. **Lower** (`hunterkai-python`, `hunterkai-javascript`) turns each tree into a
   `hunterkai_ir::Module`: SSA values per function, calls, stores, imports, exports, classes and
   string-building facts. A Python file that declares an encoding in which its code may read
   differently (`utf-7`, `unicode_escape`, `shift_jis` with other characters than ASCII, a codec that
   is not known) is lowered as it is written. A name is the one the language takes it for: the
   escapes of a JavaScript name are decoded, and a Python name has its normal form (NFKC). Positions
   and the text a report shows stay those of the file, and the local rules look for names as they
   are written. A JavaScript file is lowered as the grammar reads it, which can differ from what a
   script (not a module) means: `<!--` behind an expression starts a comment there, and so does
   `-->` at the start of a line; outside an async function `await` may be a plain name, and so may
   `yield` outside a generator, and then `await /a/g` divides. The row of a file with such an
   encoding, such a name or such code is partial and names no range, so what was found in it keeps
   its tier.
4. **Bind** (`hunterkai-flow::bind`) links modules into a program:
   - resolves imports to modules of the scan;
   - resolves call targets to functions, with an edge tier;
   - gives values **API paths** and types from spec-pack type rules and annotations;
   - applies callback, decorator, class-method and file-export rules to type handler parameters.
5. **Taint** (`hunterkai-flow`) marks sources, sanitizers, propagators and sinks from the spec
   packs, propagates class masks with function summaries, and reconstructs one witness per
   (sink, class, root cause). Request data written to a database and read back later is then
   carried from the reads to the sinks (section 5, stored values).
6. **Misuse rules** (`hunterkai-misuse`) are local patterns that need no flow: weak hashes and
   ciphers, TLS verification off, insecure randomness for tokens, JWT verification off,
   known-format secrets, debug mode, permissive CORS with credentials, insecure cookie flags, and
   risky GitHub Actions patterns. Rules meant for production code skip test, fixture, example,
   sample-data and build-tool paths, but a path never hides code the application runs: once the
   imports of the scan are resolved (as the binder resolves them, Python packages included), a
   file on such a path that production code imports, directly or through other such files, is
   checked again with those rules too. When the analysis workers stopped before that check (see
   below), the ledger's `misuse` layer row is `capped`, and a `misuse:imported-test-code` row
   counts the files left unchecked. When the imports could not be resolved at all, which of those
   files production code imports is unknown and none is checked again: the `misuse` row is
   `capped`, a `misuse:imports-unresolved` row counts the files on such paths, and the scan logs
   it, as it does for the test-scope row. The file name of a module of fixtures
   (`memberFixtures.ts`, `member.fixture.ts`) proves nothing, since a league has fixtures too:
   the rules for production code read such a file, and the scan leaves out what they found only
   where test code uses the module, production code does not, no test is named after it and it
   registers no route. The findings stay when the imports are not all known, or the routes in the
   language of the file: a framework without a model leaves those of its language unknown. A
   rule's own file exclusions still hold on the check
   of imported files: the name-based secret rules skip sample-data modules (sample, mock, fake
   or dummy, by directory or file name, but not demo), whose name says their values are
   samples, while the known-format secret rules report in every file that a scan opens. Some
   rules read how a value is used inside its own function: whether a digest is cut short on
   every use, or hashes only harmless constants or a value named only as an IV, nonce or salt,
   whether a decoded token is verified there, or by another method of its class, before its
   claims are used, and whether decoded token claims are read only for their time claims
   without deciding which statements run.
   Such a reading answers "no" whenever the value leaves the function or the walk meets a use or a
   work bound it cannot judge, so it only drops matches it understands; a work bound hit there
   also writes a capped row for the rule. Each unit's names are indexed once and these readings
   share one work budget per unit, so their cost stays linear in what they read. The workflow
   rules skip a pull request's branch name in a job or step whose condition compares the head
   repository's full name with the base repository's.

   A finding that only a setting switches on is held at Plausible (section 6) on what its own
   file shows, so files with such findings are checked once more when every file is analysed. The
   workers first ask the production code which values it gives those settings when nobody sets
   anything: a module, class or object of settings, a caller that passes the parameter, an object
   whose member is set. A value that switches the misuse on leaves the finding misuse present, and
   so does one that a caller works out or takes from a request.
   When the workers stopped before that check, the `misuse` row is `capped`, and a
   `misuse:setting-defaults` row counts the files left as they were.

   A rule can also require evidence before it reports: a weak hash is reported only where a
   security use of its digest is seen (a credential among its inputs, a function around it named
   for one such as `set_password`, a digest stored under, sent as or returned as a token, compared
   in constant time or with a credential, or used as a key),
   followed through locals (also one set after its declaration, by the function or a closure of
   it), through the elements of a loop or a comprehension, through calls that take it, into a
   function written as an argument of one of its methods, out of one written as an argument of
   `map`, and out to the calls of the function that returns it in the same file, three levels
   deep. That reading leans the other way: when the digest leaves for code the check cannot see,
   or a work bound is hit, the match is kept, and a bound also writes a capped row saying so.
   The application's own secret among the inputs, and the name of the function around the call,
   say little on their own: they do not count where the digest is seen to be nothing but a key
   of a counter or a cache, as in a rate limit by address.

   A few matches mean something only through a use in another file: a cookie signing secret
   protects nothing until the application sets or reads a signed cookie. Such a rule names the
   use as a pattern (`project_use`). Each worker says which of these uses its file's text shows,
   and the scan leaves a finding out when no file shows the use it needs. It keeps every finding
   when some of the application's source was not read (too large, unreadable, excluded by the
   user, a submodule, a failed worker), because the use may stand there. A weak digest that a
   function returns is decided the same way when other files can call that function and none of
   its calls in its own file serves security: the finding stands when the function's name stands
   as a word in any other source, template or configuration file outside the test scope, whatever
   that file does with it. A function that hands such a function one of its own parameters as it
   is, such as `matches(value, stored)` that compares `digest_of(value)` with `stored`, hashes
   what its callers pass, so its name counts as well, unless the digest only goes into a path or
   an address there. Only then are those files read again. Installed, generated,
   minified and Git-ignored files are not the application's source.

   A rule's literal tests read a name bound exactly once, by a module-level
   statement, to a literal or a list of literals, as that literal; the finding stays at the use.
   A literal compared with a credential name is the credential the code accepts, so the shape
   filters of name-based secrets do not apply there; placeholders, references and templates
   still do, since a comparison with one of them rejects an unconfigured value, and one to three
   characters are no credential. A value
   returned from a function whose own names say nothing is judged by the names its results are
   bound to at the function's plain calls in the file, one call level deep. Vendors' documented example credentials are skipped under the
   vendors' own credential names only. A text that somebody was meant to replace (`change-me`,
   `your-secret-key`) opens nothing under the name of what a service hands out, and is skipped there.
   Under the name of a key that the application signs with, or of a password that it gives an account
   or its database, everybody can read what the application works with: the finding is reported and
   says so. A name that can be either (`LANTERN_SECRET_KEY`) gives a Plausible finding. The objects
   around an entry whose own name is that of a secret are a part of it: the `password` of `smtp` is
   what a mail server asks for, and the `secret_key` of `session` is the application's own. Where
   only an object further out is that of a service (`admin` in `mail`), the finding is Plausible.
   Where the names of the file, of a class or of an object say that it is for development, for tests,
   a document or a file to copy (`settings_template.py`), the finding is Plausible, also when the
   project starts the application with these settings, and in a template (`settings.example.py`)
   there is none. Four things are not seen: a login that compares the password with such a text, one
   in a Compose file or in the `ENV` lines of a `Dockerfile`, one under the name of an API key or a
   token, and one in an entry that is called only `key` (`jwt.key`), where a value counts only when
   its format is known. The name of a class or of an attribute's object does not count as one around
   an entry, so the password of a mail server in `class SmtpSettings` is reported. A rule reports at
   most 100 findings of a file, and in a configuration file those held at Plausible count among them,
   so another one behind them can be left out: the rule writes a capped row then. Besides names and
   known key formats, the secret rules
   read positions that hold a secret whatever its name (a cookie-signing secret argument), the
   shape of a wallet recovery phrase, and provider endpoint URLs that carry an API key as a
   path segment. Translation catalogues are read for known credential formats only: files in
   folders that hold translations, JSON files in `language`, `languages` and `intl` folders, and
   files or modules that a language tag names. A tag is a listed ISO 639-1 language, alone or with
   a script, a listed ISO 3166-1 region or an area number, so `us_db` and `de_qa` are none.
   In every other file the name-based rules look at the table around an entry. An entry that reads
   as words, among texts and hardly a setting, is a displayed text and is not reported when a
   language tag names the file, the variable or a key around it (`messages_de`; the last word of
   `users_by_id` is no tag). It is Plausible without such a tag, where only a folder carries it,
   among the constants of a module, when it is a plain word, without a letter outside ASCII or the
   end of a caption, in a table of less than thirty entries, and when a run of its letters is longer
   than a word or, as in `Passwords`, has as few vowels as letters drawn at random. It is Plausible
   as well in an object of any size that is called after its texts (`LABELS`, `placeholders`) and
   holds nothing else, whatever the rest of the file holds, and in a configuration file that is
   (`messages.properties`). A value with digits among its letters or with hardly a vowel, one with a
   number, an address or a flag near it, and one with both a user and a host beside it keep their
   findings, and so do records: three objects with the same keys that no language names, and one word
   in an object of a list where a language seems to name the file (`hr.json`), unless it ends like a
   caption or its script has no capitals. A form has numbers and flags as well, so beside a value
   with letters outside ASCII they count only as a setting that a connection has, such as its port.
   With only one of user and host beside it, a value between thirty or more texts, or with letters
   outside ASCII, is Plausible. An entry of an object in which every value is a digest of one length
   is a checksum when a name says so, and Plausible when only the length of the table does, thirty
   entries here too; one that is called a signing key, a secret or another key keeps its finding. An
   entry called `pwd` looks like a command of the shell where two others of its object are called
   like one (`mkdir`, `df`), and two more for each name that a connection has too (`host`, `mail`).
   It is Plausible when its value is words in small letters. Any other value keeps its finding, since
   `ln` and `cd` are short names of fields as well. How long a table has to be and how much of it may
   be something else are cautious choices, not facts: `tables.rs` gives the reason beside each number,
   and what falls short of one keeps its finding. What this can miss: a password that reads as words,
   or has letters outside ASCII, among the texts of a language file with no setting near it is not
   reported, unless it stands in a list. What it still reports: in a small object or file that
   carries a language tag behind the word for its texts (`messages_de.properties`), a caption of one
   word when there are three or four entries or when most keys name passwords.
   Elsewhere a sentence is told from a secret by its spaces. In a script that is written without
   them (Chinese, Japanese, Thai, Lao, Khmer, Burmese) the script of the letters says it: six of
   them or more, or more of them than words and signs of another kind, read as a text. Somebody can
   have chosen such a text as a password, so none is left out for its script: it is Plausible
   wherever it stands, also where a connection takes it. One that holds something that could be a
   password itself (a long number, a year at one end, letters and digits side by side) keeps its
   finding between the settings of a connection. A word with a number and a sign behind it, a few
   such letters before a generated part, and a generated value with a letter or two of another
   alphabet inside keep their findings everywhere, and a key in the format of a known service is
   found directly beside such letters as well.
   One word in the letters of another alphabet than the Latin one, or several with a hyphen, a
   stroke or a bracket between them, are Plausible as well, and so is a word with an accent that
   stands alone, among captions only, or in an object of four captions or more that make up most of
   it, unless there is a digit or a sign that passwords have in it (a length in brackets is none),
   a user and a host stand beside it, or it stands in an object of a list. In Python the arguments of
   a call are not read for that, except those of `dict()`. The name of a setting or of a place to
   fill in, which is not reported in ASCII letters (`YOUR_KEY`), is Plausible with other letters in it
   (`VOTRE_CLÉ`). So is a value of which at least half is no UTF-8.
   A name that ends like that of a secret can hold a name of the code instead. In Python code
   these are Plausible, because a person could have chosen such a password: a short value behind
   the first line of a key file, a word of the class of keys that is the key of its entry, the
   import path of a class, one word between braces, a name that is given a word (`app=bakery`) and
   the name of a kind (`syntax_token="comment"` beside `syntax_token="string"`). All but the first
   and the last keep their findings under the name of a key that signs or encrypts (`APP_SECRET` is
   one). The path, the word between braces and the name with a word are Plausible only in a variable
   that the file neither compares nor hands on, or in a table where every value is written like
   that: a text that a password is compared with, one that a connection takes and one beside a user
   or a host keep their findings. So does a word that calls
   give an argument when one of them names a user, a host or an address. Also Plausible is a
   constant that its name calls published, a default or bad, and that its module compares with
   what the program was given only to raise an error or end the program (a warning lets everybody
   in who knows the value, and so does a check that has to be asked for, also when an earlier branch
   leaves the function for everybody else), unless another file reads it, or a collection with it,
   for more than that: any other use, as the default of a setting or in a check that lets somebody
   in, keeps the finding, and so does a key that is asked itself whether it is still a placeholder
   (`if SECRET_KEY == "changeme"`). The constants may stand in a collection or a dictionary, also
   under a loop, and a function that does nothing but refuse may be called. An error that the same
   module catches, or that answers with a redirect or a success, refuses nothing; one that another
   file catches is not seen, nor that no code calls the check, or only under a condition, nor that
   another question about the value (`len(given) < 20`) or debugging that is on by default keeps the
   known value from the check. A `try` statement around the check that only reports the error and then
   ends the program or raises again catches nothing. A file that writes an imported name of such a kind
   (`DEFAULT_LABEL`) at more than 64 places gets a `capped` row and does not count as fully analysed,
   also when no finding asks about that name.
   In configuration files the prefix by which a build tool publishes settings (`NEXT_PUBLIC_`,
   `VITE_`) makes a secret worse, since every visitor gets it: the finding says so. It is Plausible
   only where the name or the value says that everybody may have it (`VITE_SHOP_PUBLIC_API_KEY`,
   `pk_...`) and for the kinds of keys that a page has to hold by the documentation of those who
   hand them out (a map, an editor, a key that can only search), unless the value begins like the
   secret key of a server (`sk`, or a short word before a hyphen or an underscore). A key in the
   format of Google API keys is listed under every name, also that of a map: only the pages that its
   owner names make one harmless, and those do not show in the code. A file with the configuration
   of a Firebase web app is the exception. A name that ends in no word for a secret gives no finding
   by itself, so a key under `VITE_SHOP_ADMIN_KEY`, `..._SERVICE_KEY`, `..._SERVER_KEY`,
   `..._WRITE_KEY` or `..._SERVICE_ROLE` is reported only when its format is known.
   A text in the code can also take the place of a secret that nobody has set
   (`process.env.JWT_SECRET || "secret"`). A key that signs or encrypts and what opens the
   application itself are reported with every text, because everybody who reads the code knows it; a
   credential for another service only with a generated value. The finding is Plausible when the
   code reaches the text only outside production, when the file ends the program where the variable
   is missing or holds the text, when a made-up text stands in settings named for development, and
   when the names do not say what the text opens. A check counts only where it runs and nobody
   catches its error; when only another file can call it, the finding is Plausible and says so. A
   check in another file is not seen, and neither is a constant that another file holds.
   Cookie rules read the frameworks' own defaults: a credential cookie set
   without options, or with literal options that leave a flag out, is reported like one that
   turns the flag off. The workflow rules' expression reading and the nested-quantifier check
   write capped rows too when a script holds more expressions than are read, an expression is
   longer, deeper or holds more paths than its reading bounds, or a pattern is too long to
   analyse.
7. **Tier** (`hunterkai-engine`) assigns each candidate exactly one tier with its first blocking
   cause.
8. **Records, ledger and outputs** (`hunterkai-ledger`, `hunterkai-report`): findings, the
   coverage ledger, and SARIF 2.1.0, JSON, Markdown and terminal text, all escaped and
   secret-masked. SARIF regions carry start and end columns in characters (`columnKind:
   unicodeCodePoints`), converted from the byte spans through the shapes of the lines the
   findings point at (lengths and where multi-byte characters lie, no text), which the run keeps
   in `meta.json` so a report rendered later gives the same columns. The message and the steps of a
   flow in SARIF have the words of the text report, and the engine's own, which quote the ids of
   spec atoms, stand beside them as the properties `hk.message` and `hk.note`. SARIF reads a text
   in square brackets with a target in round ones right behind it as a link, so where a name or the
   code of the project holds one, a backslash between the two takes it apart. The fix notes are
   embedded in the engine when it is built and are never read from a scanned repository.

The route inventory (section 11) runs on the program step 4 binds, inside the flow analysis, and
reads nothing the flow analysis does not: the routes, the checks on them and the objects their
handlers read by a key. When a route policy is in force, its violations join the records.

The engine never runs target code and opens no network connection.

### Crash isolation

Parsing runs tree-sitter's C code on repository bytes, and a hostile file can abort a process
there. So steps 2, 3 and 6 run in **analysis workers**: the engine binary re-executed as
`hunterkai-engine worker`, as many as the source needs, fed batches of files over a pipe and
answering each file with its ledger status, its lowered module (in a compact binary form), its
misuse findings, its detected secret ranges, its inline ignore markers and, for a `tsconfig.json`
or `jsconfig.json`, its module-path aliases (section 3), which the flow analysis receives in scan
order. A project configuration (`tsconfig*.json`, `jsconfig*.json`) and a package manifest
(`package.json`) also answer with the files of the build they select or name, read as data
(`hunterkai_javascript::tsconfig`, `hunterkai_javascript::package_json`), for the test scope
(below).

- **Pre-screens** (`hunterkai-parse`) refuse inputs known to abort a grammar before it runs, for
  example Python indented 320 columns or more: a `partial` (`depth-limit`) row, never a crash.
- **Bisection.** When a worker crashes, stops answering or breaks the protocol, the files of its
  batch it had not answered run one at a time in fresh workers. The file that fails alone is
  named: a `crashed` row (or `capped` for a hang). The other files go back to the queue.
- **Restarts scale with the work done.** A scan may restart crashed or hung workers 16 times,
  plus once for every file analysed without a crash, so a large repository with a scattering of
  hostile files keeps isolating and naming each culprit. Only systematic failure stops the pool:
  workers that crash on more files than they analyse once the 16 are spent, or a worker that
  cannot be started. The files left over then get `capped` rows that say why.
- **The pool grows when files turn out to be trouble.** How many workers a scan starts with
  follows the amount of source ("How many workers", section 13), which says nothing about files
  that end their worker or hold it for long. So at the first worker that crashes, hangs or does
  not start, or once files that take a second or longer took each worker 10 s, the scan starts the
  rest of its workers, up to its thread count: one for every core without `--threads`. A few files
  at the head of the queue then cannot use up the restarts before another file is analysed, and
  a file that hangs does not hold up all others.
- **Failures inside a worker.** The lowering or the local rules can fail on a file without ending
  the worker: the file gets a `crashed` row that says which. After a failure of the local rules its
  flows are searched all the same.
- **Memory cap.** Each worker runs under a memory cap of `max_memory_mib` (1024 MiB by default,
  at least 256 MiB) that the operating system enforces: a job object's process memory limit on
  Windows (the job also ends every worker when the engine ends), the data-segment resource limit
  (`RLIMIT_DATA`) on Linux. A worker that reaches the cap fails an allocation and stops; running
  its file alone reproduces it, and the file gets a `capped` row that names the cap. The ledger's
  `worker-memory-cap` layer row is `ran`, with the cap in MiB as its work, or `unavailable` where
  the cap could not be enforced (macOS and other platforms without such a limit, or an operating
  system that refused it): never silently. On Linux a worker leaves no core file, which would hold
  scanned source.
- **Start-up.** A new worker loads its rules first and then reports ready, so a slow start (a
  busy machine, say) never counts against a file's time. A worker that is not ready within 60 s
  is stopped and counts as one that could not be started. The patterns of the code rules are
  read per grammar, when a batch first holds a file of that grammar and before its own time limit
  for that file starts. Their tree-sitter queries, which cost far more to compile, are compiled
  only for a file whose patterns the worker cannot match itself ("Speed and memory", section 13).
- **Backstops.** A parse stops at a deadline (30 s, a `capped` row); the supervisor stops a worker
  that answers nothing on one file for 60 s; a worker whose supervisor is gone ends itself after
  120 s on one file.
- **Rule queries.** Finding the places where the patterns of the code rules match gets 20 s on
  one file. Then tree-sitter's queries are stopped: what they found stands, the file is searched
  for flows as any other, and its row is `capped` at the stage `misuse code-rules`. A worker
  that matches the patterns itself (section 13) looks at a bounded number of nodes, so it is not
  stopped in the middle, but its time counts. Files that take a second or longer may take 180 s
  for each of the scan's threads in all; after that the patterns get 1 s on each file of the
  batches still to be sent, so many such files do not add up without a bound, and the rows say
  so. Like every limit in seconds, these cut at another place on another machine.

Every file ends with exactly one ledger row whatever happens to the workers.

### Failed stages

A stage that fails does not stop the scan either: the reports still list what the other stages
found. But findings may be missing, so no output and no command may treat such a scan like a clean
one. `hunterkai_report::scan_failures` reads from the coverage ledger what failed, so a stored run
says the same as the scan that wrote it:

| What failed | Rows that show it | What may be missing |
|---|---|---|
| The analysis workers stopped before every file was analysed | `lower` is `capped` | findings in the files left over |
| The analysis crashed on more source files than it finished | more source files are `crashed` than `analysed` and `partial` together | findings in the crashed files |
| The imports between modules could not be resolved | `misuse:imports-unresolved` is `capped`, or `test-scope` is and counts files on test paths | findings in test, fixture and example files that production code imports |
| The analysis workers stopped while they looked settings up in the other files | `misuse:setting-defaults` is `capped`, and `lower` is not | findings that depend on a setting: they stay plausible |
| The flow analysis | `bind`, `taint` and `witness` are `unavailable` | every flow, the routes and the violations of the route policy |
| The route inventory | `route-inventory` is `unavailable`, and the flow analysis ran | the routes and the violations of the route policy |

- **What is said.** Each failure has one sentence. It stands in every report, in the scan summary
  (`failures`), at the start of the coverage and route inventory texts and on standard error. The
  route inventory in JSON and SARIF is not `complete` then and holds the sentences too. In SARIF the
  invocation is not successful, and an error notification (`hk.scan.stage-failed`) gives the reason.
- **Exit status.** A command that ran such a scan ends with 3, after its report. It ends with 1 when
  a finding matched `--fail-on` all the same, which is the stronger message.
- **Records.** No baseline and no draft route policy is taken from such a scan, because both would
  leave out what the scan missed without a word. A list of dismissals or of the baseline that
  compares with such a scan names the failure (`failures`), because a finding the scan does not
  report may still be in the code. A `verify` whose re-derivation was not complete is no match, even
  with no difference.
- **What is no failure.** What a scan leaves out by design keeps its ledger rows and the exit status
  0: a language or framework without support, a work bound, a file that could not be read or parsed,
  or one on which the analysis crashed while it finished at least as many others. So does an
  `unavailable` row that leaves nothing out (`worker-memory-cap`, `universe:git:…`, `diff`,
  `diff-base-results`).

Tests make a stage fail through environment variables that only debug builds read
(`HUNTERKAI_SCAN_FAULTS`, `HUNTERKAI_WORKER_FAULTS`). A release build reads neither, and no setting
hides that a stage failed.

### Run state

A scan takes the repository's scan lock in the state directory (outside the scanned tree) and
writes `runs/<scan id>/` through `hunterkai-ledger`, each file atomically with a MAC:
`findings.jsonl`, `coverage.json`, `evidence.json` (the redacted slices and notes behind
`slice`, `explain` and `submit_claims`), `graph.json` (the call graph between the scan's own
functions and the located checks on each chop, behind `expand`, `callers` and `guards`),
`inventory.json` (the route inventory, section 11), `meta.json`, `verify.json` (the verify
bundle, section 9), `timings.json` (the run's measurements), the four reports, and `scan.json`
last, which marks the run complete.
The files before the measurements are written side by side, on as many threads as the scan has.
Findings, evidence, graph, SARIF and JSON are written while they are made, so none of them is ever
whole in memory. A MAC starts with the length of its file, which is known only at the end: it is
taken from the temporary file, which must still hold exactly what was written to it. Only then does
that file replace the target.
`judgements.json` holds the claim atoms judges submit. `findings.jsonl` and `coverage.json` are
deterministic: the same tree gives byte-identical files (layer rows carry work counts; measured
times live in `timings.json`).

The state directory carries a small `state-version` file, read whenever the directory is
opened: a newer version than the engine reads is refused with a clear message, the current one
is accepted, and a directory without the file has version 1 (section 12).

Every scan also writes `profile.json` before `scan.json`: where its time and memory went, per
stage of the scan and per sub-stage of the flow analysis (section 13). Like `timings.json` it is
a measurement of the run, never part of a deterministic output, and nothing reads it back.

A record lists at most the first and the last 24 steps of a longer witness and the first 32
guards and sanitizers of its chop; its message gives the totals. The cone signature covers the code
of the whole witness and every guard and sanitizer, so a dismissal lapses on any change to them
(section 12, What a record outlives).

### Masked secrets

Which secrets a scan reports and which text it may quote are two decisions. A source line is quoted
for other reasons too (the command a sink runs, a step of a witness), so the misuse rules' worker
also answers with the byte ranges of each file that no quoted text may show
(`hunterkai-misuse`, `masking.rs`), and every later step reads the file through them. The ranges
belong to the text that was parsed, so that is the text that is quoted: what a NUL byte leaves out
of it (section 1) appears in no quote. The ranges cover:

- every value a secret rule accepted, those past the most findings of a rule in one file too;
- every other place the file writes one of these values, when it has 8 characters or more, also when
  its own literal spells it with escapes or in adjacent parts;
- values written the way credentials are, whether or not a rule reports them: the value of a
  `Bearer`, `Basic` or other authorization scheme, the password of a URL, the value of a `-p` option,
  and what a name ending in a credential word is given (`DB_PASSWORD=...`, `"apiKey": "..."`,
  `--token ...`), in test code and comments too. Where the code joins string literals, side by side
  or with `+`, their text is read in one piece, with the 200 bytes in front of it
  (`joined_text.rs`);
- every string literal of a code unit in which a bound cut the queries of the code rules (their time,
  their open matches or their evaluations): which of the literals a rule would have accepted is not
  known. A literal of 8 characters or more is masked elsewhere in the file as well; one that reads as
  words only in strings and comments, because in code the same words are names. The code around the
  literals stays readable.

Two of these say little by themselves. A `-p` option also names folders, ports and projects, so a
value that stands on its own (`-p value`) counts only when it looks generated: 8 characters or more
with capitals, small letters and digits, or with letters and digits that take turns. A value that is
written at the option (`-pvalue`, `-p'value'`, `-p=value`), or that a command that logs in is given
(`sshpass -p value`), counts from 6 characters on unless it is a port, a path or a plain word. And
`pass` ends ordinary words: a name such as `SSHPASS` or `compass` counts only with a value of 8
characters or more that has letters and digits.

A masked value shows a short prefix, its length and a short hash. Placeholders, references and plain
words stay readable. The bounds of this reading fail towards masking: what was not looked at is
masked as one range, and the file is a `capped` row of the ledger that names the stage
`secret-masking` (`code-rules` when the queries were cut). Slices, the descriptions of checks and the callees of unmodelled calls carry less
still: the contents of strings are left out.

The analysis also puts names together from the strings of the code: the path of a webhook's route is
often built from a token that a settings file holds. In the paths of routes, the callees of
unmodelled calls and the descriptions of checks, every secret of 8 characters or more that a rule
reports is masked, whichever file holds it. Its masked form is enough to know it again
(`DetectedSecrets`). Past a work bound, a name that may hold one is masked as a whole, with the
`capped` row `secret-masking:names`. The route policy is matched against the paths as the code gives
them, and a drafted policy names a route whose path holds a mask by its handler.

This has limits. Another file that writes the same value where nothing marks it as a credential
still shows it. A value written in another encoding stays readable, and so does one shorter than 8
characters away from the place a rule reported, one that reads as a plain word, and one that the
code puts together in another way than from literals side by side or with `+` (`join`, a format, a
variable for a part of it). A value without quotes is read up to a shell escape in it (`ab\$cd`),
and what follows stays readable. A file, function or class named after a secret keeps its name.

### Test scope

Test, fixture and example code is analysed like every other file, but a synthetic secret in a
fixture or a flow inside a unit test is not a finding about the application. Such findings carry
`scope: "test"` (`hunterkai-engine::test_scope`):

- **The rule.** A file is in test scope when its path, compared ASCII case-insensitively, has a
  directory named `test`, `tests`, `__tests__`, `spec`, `specs`, `fixtures`, `__fixtures__`,
  `testdata`, `test-data`, `test_data`, `example` or `examples`, or a test module's file name
  (`test_*.py`, `*_test.py`, `conftest.py`, `tests.py`, or a name with a `.test.` or `.spec.` part),
  and no production module imports it or names it in a string, directly or through other
  test-scope files (the imports the binder resolves, packages included). A module the application
  loads by a name written in its code (`importlib.import_module("tests.plugin")`,
  `import("./x.js")`, a dotted path in a settings module) runs as one it imports does, so a string
  constant that names a module of the scan, as a dotted module name (or a name inside one), a
  relative specifier or a file path, links the two like an import (`hunterkai_flow::module_links`).
  So does a load whose name starts with text the
  code fixes (`import_module("tests.plugins." + name)`,
  `` import(`./__tests__/plugins/${name}.js`) ``): it links every module whose dotted name or path
  starts with that text. A JavaScript load is read through the project's path aliases as an
  import is, so `` import(`@/fixtures/routes/${name}`) `` links the modules under the directories
  `@/fixtures/routes/` maps to. A relative Python name starts from the package the call names
  (`import_module("." + name, package="tests.plugins")`). The calls that load a module by a name
  their argument holds are spec data (`module_loaders`: `importlib.import_module`, `__import__`,
  `importlib.util.spec_from_file_location`, `require`, `module.require` and others), and the
  specifier of every `import()` expression is read the same way. A finding
  is in test scope when every file it names (its location, its source and each listed witness step)
  is, or when every import is known and either its location (for a flow, the sink) is in test scope
  or its source is in test code: a file in test scope that is a test module or lies in a test or
  fixture directory. An example directory alone does not make test code, since an example stands
  for an application that uses the code. The rule takes code that no production module imports to run
  only under a test runner: a sink there would then never run in the application, whatever data
  reaches it, and a source there never produce data in it. The two limits below say where that is
  wrong. The flow analysis keeps the root causes of sources in test code apart (section 5,
  witnesses), so a production source always has a finding of its own, and a call in production code
  never resolves to test code (section 4). Any other flow stays a production finding, one that
  passes through a test helper on its way between production code included. When the imports are not
  all known, only the first rule applies.
- **Hostile repositories.** The rule reads paths, resolved imports and the module names
  written in the code only. No in-tree file, trusted or not, can add a pattern, remove one or
  mark a file as test code: not `.hunterkai/`, and not a test runner's own configuration
  (`testpaths`, `roots`, `testMatch`), so a repository cannot hide production code it imports,
  or loads by a name it writes out, by calling it a test. A module named `tests/db.py` or
  `__tests__/runner.js` that the application imports, or loads by its name, stays production.
  The first limit is code on a test path that runs in production without an import: a file that a
  framework serves by its path, such as `app/api/test/route.ts` in Next.js, or a server that
  `package.json` starts, such as `examples/server.js`. No module imports it, so it counts as test
  code: its findings are counted and not listed, and the route inventory leaves its routes out.
  The second limit is a module on a test path that the application loads by a name it builds at run
  time (read from configuration or the environment, or joined from values the code does not
  fix): nothing in the code names it, so it counts as test code, and calls from production
  code into it are left out (section 4). The `test-scope:calls-left-out` row counts every call
  in production code that lost a target in test code, so such a module never disappears
  without a trace. When the imports cannot be resolved, the rule cannot tell such modules
  apart, so the `test-scope` row is `capped` and the scan says so. When the scan has modules on
  test paths, the `test-scope:computed-module-loads` row counts the loads in production code
  whose module the code does not say: its name starts with a value the code does not fix or with
  a name of the module that one of its functions assigns too, or with `@/` or `~/` when no path
  alias maps it, or is relative to a package the code does not fix or to the module the program
  was started with. The row counts the loads the spec rows name and `import()` expressions; it
  knows nothing of a loader the application wrote around another mechanism.
- **Files the build leaves out.** A TypeScript source (not a declaration file) off the test
  paths is *left out by the build* when the configurations of its nearest configuration
  directory all read and exclude it (with a pattern other than one naming their output
  directories), no configuration of the scan selects it, no package manifest names it as an
  entry point or in a script, production code neither imports nor names it, and every import
  of the scan is known (`hunterkai-engine::test_scope::BuildExcluded`). A compiler exclusion
  only means the compiler does not check the file, and other tools may still build and run it,
  so such a file stays in production scope and the ledger counts it. Production code that reads
  the file's text (a server that shows code samples, say) does not change this: the same code
  may also run the file by a path it builds, in a child process, or from a copy it writes.
- **The other path rule.** The misuse rules' `non-production` path set
  (`rules/misuse/common.yaml`), which the route inventory and the production-only misuse rules
  read, is wider (mocks, demos, build-tool scripts). Every conventional form this rule names is
  in it too, except a `specs/` directory; a unit test pins that, so the two stay in step. Three
  signs of a module that lies beside the code are in neither, because they prove nothing: a file
  name of fixtures (`memberFixtures.ts`), a file name of helpers for tests
  (`orderTestHelpers.js`), and in Python a class of a package that makes objects for tests
  (`class MemberFactory(factory.Factory)`, where `factory` is no module of the project). The uses
  between the modules decide about such a file
  (`hunterkai-engine::test_scope::fixtures_of_tests`). Where tests alone use it, the
  production-only misuse rules leave it out, and a flow that ends in a module of helpers is in test
  scope. The ledger counts these modules and what was left out of them. A module stays production
  code when production code imports it, a page that shows example records included, when nothing
  but a build tool uses it, when it registers a route or a framework's routes were not all read,
  and when a host runs it by its place: a module below `api/` or `functions/` that exports a
  handler.
  A helper or a module of such classes stays production code too when something starts it by itself
  (`hunterkai-engine::start_files`): it is a program (`if __name__ == "__main__":`), it is a command
  of a Django project, a file off test paths that is no code and not for development names it (a
  crontab, a service, a container, a script of `package.json`, the script or the settings of a
  build, a document), or a text in production code does (`"python -m shop.jobs"`,
  `"./dist/jobs.js"`, `"shop.jobs:run"`).
  In a project of several npm packages one uses another by the name in its `package.json`
  (`@shop/mail/text/welcome`), or by the one that its own manifest gives the package
  (`"store": "workspace:@shop/db@*"`), and a package has names for its own modules (`#lib/tokens`).
  These uses count here and for the programs that fill a database (section 6, "Data for
  development"), though the flow analysis takes such a name for a library
  (`hunterkai-engine::packages`). A name may lead to what a build writes, which is no file of the
  scan. Production code that imports one counts as a user of every module of the package when the
  manifest maps the name to such a file, and otherwise of the modules with that file name. A test
  counts as a user of none. Where production code imports a name that nothing explains, such as an
  alias in the settings of a bundler, and that is no library in a manifest of the project, it
  counts as a user of the modules off test paths with that file name. The resolver of the flow
  analysis says which names lead nowhere (`hunterkai_flow::ModuleLinks::unresolved`), so a file of
  the same name that the module imports as well explains no alias.
- **Views.** The reports in text, Markdown and SARIF and the `findings` method leave test
  findings out unless asked (`include_tests`, the CLI's `--include-tests`), and the text and
  Markdown reports say how many they left out; so does the CLI's default exit code. JSON carries
  every finding with its scope, and the scan summary counts them by tier.
- **Classes of tests.** A library can say that a value is test data where the path does not. A
  secret in the body of a class that descends from the test case of a test framework is in test
  scope, unless code outside the tests uses its module, since that code can read the class. One that
  is declared in the body of a class that descends from a factory (factory_boy, the replacement for
  fixtures), or handed to such a class in a module that defines one, belongs to a record that
  somebody made up: it is in test scope when tests alone use its module, and Plausible otherwise,
  because the scan does not know whether the record becomes an account of the running application. A
  secret in a method of the class stays as it is, since a method can open a connection, and so does
  one that code without a factory of its own hands to it, since that code may make itself an account.
  Whether other code reads the declared value from the class is not asked: a connection that is given
  `PersonFactory.password` leaves the value at Plausible. The base classes are data (`test_data` in
  `rules/misuse/common.yaml`), and `hunterkai_flow::library_classes` finds their descendants
  through imports and the classes in between. A base class of unknown origin decides nothing, and
  only secrets are asked about: any other finding in a test case outside a test path stays a
  production finding.
- **Settings for tests.** A module of settings outside the test paths can say by its name that it is
  for tests (`testing_config.py`, `config/test.js`, `settings/ci.py`; the path set
  `settings-named-for-tests`). The name is a hint, and the code that uses the module decides about
  the secrets in it. When only tests use it, or nothing does (a test runner is told the name on a
  command line or in the environment), they are in test scope. Code outside the tests that imports
  the module, or names it in a string of its own, runs with it: they stay production findings. The
  name of a file beside that code is one, as `app.config.from_pyfile("testing_config.py")` in Flask.
  When such code only has the name as an entry of a collection, or imports a module by a name that
  it builds (`importlib.import_module("config." + name)`, `require("./config/" + name)`), they are
  Plausible, because the scan does not know which settings it picks, and so they are when a file of
  a container, a process manager or a shell names a Python module. A path that is joined from parts
  is not read as such a name, in Python (`os.path.join(here, "config", "testing.py")`) or in
  JavaScript (`path.join(__dirname, "config", process.env.NODE_ENV || "testing")`), and neither is a
  name that is built for another loader (`app.config.from_object(f"config.{name}")`,
  `DJANGO_SETTINGS_MODULE`). Settings that the application loads in one of these ways can be in test
  scope although it runs with them. A secret beside the address of another machine is not asked
  about: it may open that machine. A configuration file named for tests (`testing.ini`,
  `application-test.yml`) or for a test tool (`cypress.env.json`) is read by programs that the scan
  does not see, so its secrets are Plausible, unless an entry of the file names another machine.
  Whether the application itself reads the file is not asked, so the secrets that it runs with are
  Plausible there as well, also in the file of a product with such a word in its name
  (`speed-test.yaml`).
- **Ledger.** Layer rows count what the rule did: `test-scope` (files in test scope; `capped`
  when the analysis workers stopped before every import was known, or the imports could not be
  resolved), `test-scope:findings`,
  `test-scope:imported-by-production` (files on test paths kept in production scope because
  production code imports or names them) and, when the flow analysis had test code,
  `test-scope:calls-left-out` (calls in production code that lost a target in test code).
  `test-scope:computed-module-loads` counts the loads whose module the code does not say
  (above). When tests alone use a module off test paths, `test-scope:modules-of-tests` counts such
  modules, and `test-scope:modules-of-tests:findings` the findings of the production-only misuse
  rules that were left out of them. `test-scope:package-names:comparisons` is `capped` when a
  project has too many names of its own packages to compare, or one longer than any path; nothing
  is then left out for what the tests alone use. When the scan has a project configuration,
  `test-scope:build-excluded-kept` counts the files the build leaves out, which stay in
  production scope. It is `capped`, with no file counted, when a configuration or manifest went
  past a limit of its reader, there are too many of them, matching the paths took too many
  steps, or the imports were not all known; a configuration or manifest that could not be read
  is taken to select, or name, every file below its directory.

## 2. Crates

| Crate | Owns |
|---|---|
| `hunterkai-core` | Shared types: spans, languages, classes, tiers, finding record, coverage ledger, claim atoms, occurrence ids, hashing |
| `hunterkai-ir` | The IR and its golden-test dump |
| `hunterkai-universe` | File enumeration (guided by Git's listing in a Git working tree), classification, skip rules, hashes; the change sets of diff scans (section 10) |
| `hunterkai-parse` | tree-sitter parsing, error ranges, depth guard, Vue/Svelte splitter |
| `hunterkai-python` | Python lowering |
| `hunterkai-javascript` | JavaScript, TypeScript and TSX lowering |
| `hunterkai-specs` | Spec-pack format, validation, path patterns, built-in packs from `specs/` |
| `hunterkai-flow` | Binding, API paths, call resolution, taint propagation, witnesses |
| `hunterkai-misuse` | Local misuse rules and GitHub Actions workflow rules |
| `hunterkai-ledger` | Run state outside the tree and its schema version file, coverage ledger assembly, disposition log |
| `hunterkai-report` | SARIF, JSON, Markdown and terminal writers; escaping; number types; diff-scan listing and the CI gate |
| `hunterkai-engine` | The `hunterkai-engine` binary: pipeline, tiering, CLI, JSON-RPC sidecar |
| `hunterkai-conformance` | Test-only conformance harnesses: spec-row snippets and the fixture corpus, run through the libraries and compared with committed baselines |
| `packages/hunterkai` | The `hunterkai` npm CLI (TypeScript): commands, engine launcher, BYOK funnel, MCP server |

## 3. API paths

An **API path** names a value by its origin, independent of local names:

| Code | API path of the value |
|---|---|
| `from flask import request` then `request.args` | `flask.request.args` |
| `request.args.get("q")` | `flask.request.args.get()` |
| `import sqlite3; c = sqlite3.connect(p)` | `sqlite3.connect()`, canonicalised by a type rule to `sqlite3.Connection` |
| `c.cursor()` | `sqlite3.Connection.cursor()` → type `sqlite3.Cursor` |
| `const cp = require("child_process"); cp.exec` | `child_process.exec` |
| `import express from "express"; const app = express()` | `express()` → type `express.Application` |
| handler `(req, res) => …` passed to `app.get(path, handler)` | `req` is typed `express.Request` by a callback rule |
| a value of unknown origin, then `.strip` | `?.strip` |

Rules the binder follows:

- **Imports.**
  - Python `import a.b` binds `a`; `from a.b import c` binds `c` to `a.b.c`.
  - JavaScript `require("x")`, default and namespace imports bind the module path `x`. Named imports bind `x.name`. A `node:` prefix is dropped.
  - Python has some modules loaded before any code of a project runs (`os`, `sys`, `io`, `time` and others, listed in `hunterkai_ir::interpreter` with how the list was measured). A file or package of the scan never stands for one of them, so a planted `os.py` hides no call of `os.system`. A relative import, or an import by the name of its package, still means the file.
  - Relative imports that resolve to a file of the scan are **internal**: they bind to that module's functions, classes and values, not to API paths. The scanned folder may be a package itself: `from . import views` in one of its files means its `views.py`. HunterKai does not know what that package is called, so it does not follow an absolute import by its name (`from shop import views` in a scan of the folder `shop`).
  - A bare JavaScript specifier that matches a path alias of the project (`compilerOptions.paths` and `baseUrl` of each `tsconfig.json` or `jsconfig.json`, read as data and scoped to that file's directory) is internal when an alias target is a file of the scan. It keeps its library API path as well, so the project's own configuration cannot hide a library call. A configuration file that does not parse is a coverage-ledger `config` row in state `ignored-invalid`; one larger than 1 MiB, with more than 256 `paths` entries (the first 256 are read), or with an entry over 1 KiB or more than 16 targets (the rest is read), is a row in state `ignored-capped`.
- **Fields and calls.**
  - A field read appends `.name`.
  - A call appends `()` to the callee path.
  - A method call's callee path is the receiver's path plus `.method`.
- **Types.** After each step, the binder looks the path up in the spec type rules; a match replaces the path by its canonical type. Annotations type parameters and variables: `def f(db: Session)` with `Session` imported from `sqlalchemy.orm` gives `db` the path `sqlalchemy.orm.Session`. A variable annotation adds its type to the value's own paths. `Annotated[T, ...]` types a value like `T`, and its metadata (`Depends(get_db)`) counts like a parameter default for decorator rules, also through a type alias (`SessionDep = Annotated[Session, Depends(get_db)]`, `type SessionDep = ...`).
- **Merges.** Phi and select values carry the union of their inputs' paths. A value keeps at most 8 paths: the first that reach it in the binder's order (of one set merged at once, its smallest path ids), and a path arriving at a full value is dropped. The values that dropped one are counted in the ledger row `binding:max_paths_per_value`, and the distinct paths left out for being longer than a path may be (512 bytes) in `binding:max_path_bytes`.
- **Checked values.** The IR records the conditions of filtered comprehensions. When a
  comprehension or generator has `if` clauses and its element (or the key or the value of a
  dict comprehension) is a variable one of its `for` clauses binds, the element is a checked
  value of that variable, naming a check of its function: a formula that keeps the
  conditions' `and`, `or` and `not` structure with the values they test (calls, comparisons
  with their operator, names), at most 32 leaves and 8 levels deep. A checked value carries
  its input's paths and types; what its check proves is decided by the taint stage (section 5,
  character checks).
- **Spec-pack patterns** (`hunterkai_specs::pattern`) match these paths: `*` matches one segment, `**` matches any number, and `{a,b}` matches alternatives.
- **Callbacks in options objects.** A callback rule's `callbacks` may name an entry of an
  options object rather than an argument: `callbacks: [filename]` on `multer.diskStorage`
  types the parameters of the function in `diskStorage({ filename: (req, file, cb) => ... })`.
  A name matches a keyword argument first, then the entries of object literals passed to the
  call (directly or through a module-level constant). The binder remembers which registration
  call typed each parameter, so a sink on a typed callback parameter can read that call's
  arguments (see "Uploads into served directories").
- **Component templates.** A Vue or Svelte component's markup is not JavaScript, but some of its
  constructs hand an expression's value to the browser as HTML: Vue's `v-html="expr"`, a bound
  `innerHTML` or `outerHTML` property (`:innerHTML`, `v-bind:innerHTML`, `.innerHTML`, without
  the `.attr` modifier) and Svelte's `{@html expr}`. The parser's markup scanner finds them
  (stepping over `<script>`, `<style>`, comments, `{{ }}` interpolations and Svelte `{...}`
  tags, so a `<` inside an expression never starts a tag; a `<template lang="pug">` is not
  scanned) and parses each expression at its absolute position. The lowerer puts them in one
  function, `<template>`, a child of the module body, so their names read the component's script
  bindings, with every value event handlers store into them. Each binding is a call of kind
  `Jsx` whose callee is the element's tag (for `{@html}`, the innermost open element, empty at
  the top level) and whose one prop is the directive (`v-html`, `v-bind:innerHTML`, `@html`),
  so a `jsx-prop` sink matches it like a JSX property (`*.v-html`). Text interpolation is
  escaped by both frameworks and is not lowered. Names only the template binds (a `v-for`
  alias, a slot prop, Options API data reached through the instance) carry no taint. At most
  1,024 bindings of 16 KiB each are kept per file; the others, and expressions that do not
  parse as one expression, are partial ranges.
- **Frameworks without a model.** A web framework the spec packs do not model gets a coverage-ledger
  framework row with `modelled: false` when code outside test scope uses it: imports one of its
  modules, re-exports from one, names one in an `import()` expression, or reaches one through the
  package it imports (`import tornado`, then `tornado.web.Application`). The list is data
  (`unmodelled_frameworks` in the packs `python/unmodelled-frameworks` and
  `js/unmodelled-frameworks`) and models nothing; `except` leaves out clients and build
  configuration. Every report then says that request data entering through that framework is not
  followed, and the route inventory (section 11) is not complete, because the routes registered
  through it are missing. A library through which an application registers no HTTP route, such as
  the server of `socket.io`, has a row with `routes: false`: the reports name it, and the
  inventory, which misses nothing of it, does not. A framework loaded by a name built at run time,
  or one that hands out its functions without an import, is not named.
- **Conditional callback rules.** A callback rule may require constant arguments of the registration call (`when`: `addEventListener("message", handler)` types the handler's event as a message event, a click listener gets nothing). A condition that cannot be decided at a call (an event name held in a variable) does not apply the rule: a rule that types a parameter as a source must not guess.
- **Functions a framework finds by their file.** Some frameworks call a function that no code
  registers: Next.js renders the default export of `app/search/page.tsx` for `/search`. A
  file-export rule (`file_exports`) names the places as globs over paths from the scanned folder,
  the exported names the framework looks for there, and the types of their parameters. It applies
  to the function the module exports under such a name, directly, through a variable or re-exported
  from another module, and only when the scanned code imports the framework (`when_imported`):
  folder names alone show nothing. A function that a call wraps before it is exported keeps no
  parameter types.

## 4. Call resolution and edge tiers

The binder resolves a call to user functions of the scan:

- direct calls to a module-level function;
- imported functions;
- methods through `self`, `this`, `super` and known class instances (the class hierarchy is resolved within the scan);
- constructors;
- function values passed as arguments, which matter for callbacks.

| Resolution | Edge tier |
|---|---|
| exactly one target proved | `strict` |
| 2 to 3 possible targets (k_max = 3) | `wide` |
| more than 3 | `weak` |
| name-based method match on an unknown receiver | `wide` |
| no target and no spec model | `unknown`: taint passes from receiver and arguments to the result by default, and the witness is marked |

Library calls are not resolved to code (no dependency source is analysed). Spec atoms model
them; otherwise they are `unknown`. A propagator row without `from` says that a call only reads
what it is given (`console.log`), so it carries no taint anywhere. Unmodelled library calls that
receive tainted data are counted per callee path in the ledger's `unmodelled_calls`, which is
the list of known holes.

**Functions handed to an unresolved call.** A library call HunterKai cannot resolve, and that
no callback rule models, may run the functions it receives: each function passed as an
argument gets the call's receiver and its other arguments in its parameters, and its return
values reach the call's result, all at the `unknown` tier (the default rule). Python binds a
method's receiver when the method is read: a method read through an instance (`obj.method`)
or any class method already has its receiver when it is passed, so that parameter gets
nothing, while a method read through its class (`Cls.method`) takes its receiver from the
call like any other argument. Every other parameter may get every value, keyword-only and
`**kwargs` parameters included: the library makes the call, and it may pass on a value it got
by position as keyword arguments (`pool.apply_async(fn, args, kwds)` passes the mapping
`kwds`). JavaScript functions have no receiver parameter, so there every parameter may get
every value.

**Functions that a library call wraps.** A `runs-function` row of the spec data names a library
function that gives back a way to run the function it gets, such as `util.promisify(exec)`. A call
of what it gives back counts as a call of that function with the same arguments, so the sinks and
the callback rules of the function apply. The call answers with what the function hands to its
callback, which no model of the function describes, so the default rule stays beside the model.
`except` names the functions that are run in another way: the timers have a promise form that takes
the delay first. A call of these wrapped functions keeps the default rule alone:

- a function of the scan, which answers through its callback and not with what it returns;
- one that the code first binds to an object (`util.promisify(db.query).bind(db)`);
- one that a caller chooses: a parameter or a field of `this`, a part of one, or a value that may be
  one, in the function that wraps it or in one around that. A parameter holds what all callers pass,
  and a field of a class what all its objects hold. So a helper such as
  `(fn, ...args) => util.promisify(fn)(...args)`, which runs `exec` for one caller and
  `crypto.scrypt` for another, would count as both for each of them. The code alone says which values
  these are, so the order of binding cannot change the answer.

When a helper gives such a function back (`util.promisify(named(exec))`) or keeps it in an object of
its own or in a module-level name, it still counts as every function the helper gets, as it does in a
direct call.

**Matches by method name.** A method call on a receiver HunterKai knows nothing about may run
a method of that name of a class of the scan, but only one that could be there:

- the method is written in the call's language (a JavaScript call never runs a Python method);
- the receiver is not a literal, text, an operator result or `super`, whose methods are the
  language's or a known base class's;
- it is not a constructor, and the call's arguments fit its parameters (never more positional
  arguments than it takes unless it collects the rest; in Python every required parameter
  given and every keyword named);
- its class, or a subclass, is referred to from a module related to the call's module through
  imports (one imports the other, directly or through other modules), the only way an
  instance can get there.

A matched method receives the call's arguments, not its receiver: the receiver's own taint says
nothing about the fields of an instance, which live in the class's field slots. A call whose
name matched only methods that do not fit is unresolved: an `unknown` call site in the ledger.
A name match is never a `strict` edge.

**Production code never calls test code.** A call in production code (a module outside the test
scope, section 1) never resolves to a function, a class, a callable instance's class, a method
matched by name or a callback a callback rule runs when it is defined in test code (a test module,
or a file in a test or fixture directory, that no production module imports or names). Only a
value a test put into the callee, such as a stub a unit test hands to a production object, could
bring such a function to the call, and that never happens when the application runs. They are left
out before the targets are counted, so they change neither the fan-out nor the edge tier, and a
call left with no target falls back to its spec model or the default rule. The library base
classes of a class left out do not name the call either, so a unit test's subclass of a library
class never makes a production call a sink or a stored-values write. The calls that lost a value
or a callback this way are counted (the ledger's `test-scope:calls-left-out` row): a module the
application loads by a name it builds at run time cannot be told from test code (section 1), so
what is left out is never left out without a trace. Calls in test or example code resolve as
before (an example may import test helpers), and when the imports are not all known nothing is
left out.

## 5. Taint propagation

- **Facts.** A value's taint is a `ClassMask` (one bit per vulnerability class) plus its source
  provenance. Sources set the bits of the classes they are relevant to; the headers of a request
  set all but the one of open redirects (`except_classes`), because a page of another site
  cannot make a visitor's browser send a header. An atom whose values do harm only under a
  condition the engine cannot decide names it (`harmful_only_if`): Next.js hands a page the
  dynamic segments of its URL percent-encoded, which rules out most harm to a file path, a
  command or a redirect but not all of it. Its flows stay Plausible, and the sink step of the
  witness names the condition. A sink names one the same way: whether a deep merge of a library
  writes to a prototype depends on its installed release, and whether an address in the body of a
  request does harm depends on the service that gets it, which the code does not show. A flow
  that is weaker for another reason keeps that one. Sanitizers clear their
  classes' bits on the call result. Propagators copy masks between the receiver, the arguments
  and the result as their atom says. An atom may leave classes undecided (`except_classes`):
  they pass at the `unknown` tier, as through a call without a model. A query parameter is
  text, so a flow of one into a database filter stays Plausible: only text the code parses can
  become a query operator. An atom may apply to some calls only (`when`, `unless`: conditions on
  the arguments, as a sink has them) and stand in for others that say less about such a call
  (`instead_of`). Where the conditions cannot be decided, all of them apply, and what only one of
  them says of texts does not count (`args.get(name, type=reader)` after `reader = str if plain
  else json.loads`). An atom that finds none of its arguments in a call with spread ones
  (`verify(...args)`) says nothing of these: they pass at the `unknown` tier, as through a call
  without a model.

  Signed tokens need both. A signature says who signed a token, not who wrote the
  text in it: a name that a user chose at sign-up, a profile of an identity provider and the
  content of a link that the server signed come back as they were given. So the claims of a token
  are request data whether its signature is checked or not. In JavaScript, and for content that
  `itsdangerous` signs, the claims of a checked token leave every class undecided, because only
  what the server gave the signer says whether a client chose it; without a check, or with a key
  the token itself brings, they are the text of the token. What a check does add is the type of a
  registered claim: a library that refuses a token whose `sub` is no string makes that claim a
  text (`text_fields`, see Texts below), unless one of the options stands in the call that switch
  this off (`verify_sub`, `verify_jti`). What the options object holds is read with what the
  program stores into it, spreads into it or passes as `**` arguments
  (`hunterkai-flow::option_values`). Where the program writes the option into a parameter, nothing
  says which objects get there (`list.forEach(fill)`), so only options written in the call itself
  are known then. A library that gets the object is taken to read it. Where all this does not show
  whether the signature is checked, the token counts as unchecked. Every other value kind
  propagates from its inputs, but for what an operator gives.
- **Operators** (`hunterkai-flow::operators`). The result of a comparison, of `not`, `in` or
  `typeof` says something about the operands and holds nothing of them: no class passes. What the
  answer decides is another value: `x === "a" ? x : "b"` gives `x`, and `x || "b"` one of its
  operands. The arithmetic of JavaScript gives a number, `+` aside, which joins texts. A number
  clears what a conversion to a number clears, so it can still name a host. The operators of Python
  work on texts, lists and paths too and pass them whole. So do `==`, `!=`, `<` and their like: a
  class may answer them with an object that holds the other side, as a column of an
  object-relational mapper does. Where every side is data (a constant, what a source reads and what
  the code reads out of it, what methods of these, operators and branches make of them, a parameter
  that every call gives data), the language answers itself, and nothing passes. The operands keep
  their edges either way, and a comparison goes on counting as a check of what it compares.
- **The length of a text or a list** (`hunterkai-flow::lengths`). In JavaScript `values.length` is a
  number and holds nothing of the values, so a query that numbers its placeholders by the list of
  them takes nothing from it. An object of a request holds under `length` what the client wrote
  there, so the analysis asks what the value is. A list literal, a text the code builds, the
  parameter that collects the rest of the arguments and a field a library checked for a text are a
  text or a list, and so is the result of a call where a spec row says it (`texts`, `sequences`,
  `own_keys`, or `collects` of a callback rule). A name, an argument, a returned value, a captured
  variable and a field are one when all that the code puts there is. What a request holds, an
  element of a list and the result of any other call may be an object, and their length keeps the
  data, also behind a check such as `Array.isArray(ids)`.
- **Texts** (`hunterkai-flow::texts`). An operator of a NoSQL query is an object (`{"$ne": null}`),
  so a value injects one only where the program gets an object for the text it expects. The spec
  packs say which values of a request are texts (`texts`: a header, the address, a route parameter;
  `named_texts`: the query string of a framework that builds no objects of it, read by a name), the
  declared types a library checks say it of parameters and model fields (`str`), and the program
  shows it of what it builds: a template literal, an f-string, a concatenation, the result of
  `trim()`. Such a value loses the NoSQL class unless something on the way to a query makes an
  object of it: a call that parses it (`parses`: `JSON.parse`), a name in the query that a request
  chooses (`{[field]: value}`), or a name under which a text does harm as it is (`text_keys` of the
  sink: `$function`, `$group`), written there or passed as a constant to where the name is computed
  (`by("$where", text)`). A computed name that comes from neither a request nor such a constant
  counts as harmless. A conversion before the parser (`JSON.parse(String(text))`) changes nothing.
  Where only a call without a model may do so, the finding is Plausible and names that condition.
  Walks over the graph, in every calling context, find those values before anything is propagated.
  They reach at least what the taint does, so where they say nothing the flow stays what it was.
  What an Express query, a JSON body, a JSON cookie or a field declared as `dict` or `Any` holds
  can be an object and stays one. So can a form value that Flask converts with a function
  (`args.get(name, type=json.loads)`), and a field declared `str` whose validator runs after the
  check of the type and returns anything but what it got or a text (`converted_by` of the checked
  types). A route converter or a pipe of the application that turns a part of the address into an
  object is not seen.

  A pattern is another matter: a text is all it takes. `.*` finds every document, whatever the
  program compared it with. So a text keeps the class where it stands under a name whose value a
  database reads as a regular expression (`pattern_keys` of the sink: `$regex`), and where a row
  that makes a pattern out of a text (`makes_pattern`: `new RegExp`, `re.compile`, `bson.Regex`)
  puts it into a query. It is harmless there only as what an escape for all special characters
  returned (`escapes_patterns`: `re.escape`, the packages that do nothing else, or a replacement
  of the program that puts a backslash before each of them and before no letter and no digit, of
  which it would make a sign: `\S`), whole or joined with other such texts
  and constants (`joins_texts`). What cuts or changes an escaped text afterwards may leave half an
  escape, so the text counts as a pattern again. A check of the text holds such a finding only when
  it refuses patterns such as `.*` too. A number or an id that a framework makes of a part of the
  address or of a query value (`<int:number>`, `<uuid:id>`, `type=int`) counts as a text here,
  although it holds no sign of a pattern, so a query with one in a pattern is reported. The same
  text may go into another query as a plain value.
  Walks from every pattern that a request may choose, and from every value that may be an object,
  show which queries they can reach. A query that neither reaches has no finding of such a text, or
  a Plausible one where only a call without a model may parse it or bring one of the two. An object
  that another source gives is no harm of a value that is always a text.
- **Fields a library fills in** (`hunterkai-flow::library_fields`). The object that describes an
  uploaded file holds what the client sent, its name and its content, beside what the library
  decided: the folder it wrote the file to and the name it made up. Which fields are the library's
  own is spec data (`library_fields`), and a read of one takes nothing from the object as a whole.
  The application may have a say in them. The value its own function hands the library
  (`chosen_by`: the callbacks of multer's `diskStorage`), the one it writes into an option (`dest`)
  and what its code stores into the field reach every read of the row's fields, whichever upload it
  is about. The row counts only where the scan shows how the library is set up (`set_up`): with the
  storage of another package, a function from one, a callback handed on to code outside the scan,
  or a middleware that another module of the scan does not explain, the read keeps the taint of the
  object. So it does when the code puts another object in the place of the library's. What is in
  the file stays the client's: a call without a model that gets the path of the file (`stored_at`),
  or one that opens it (`opens`), passes the object on. Other fields hold what the client sent
  without some characters (`never_holds`): the parser of multer's uploads and Django keep the last
  part of a file name, and a content type is two names with one `/` between them. The paths of
  files read that as they read a replacement (above), and `split("/")` gives parts without a `/`;
  for every other class the text stays what the client sent. A name that multer joins to its folder
  starts no path, so it names no drive (`in_folder` of the sink). An option that changes what a
  field holds (`preservePath`, `unless_named`) or a call that does (`any()`, which takes form
  fields of every name, `unless_called`) anywhere in the scan switches the row off.
- **Source guards.** A source atom may name fields of the object it is read from whose checks
  are the guard that matters for it (`guarded_by`: `origin` of a message event, the sender).
  Such checks are not on the data's own path, so the chop does not see them; the checks of
  those fields in the function that reads the source are listed with every finding it starts.
  As with every guard in this version but the character checks of comprehension filters (below), a
  listed check does not clear the flow; one that decides it holds the finding for review
  (undecided checks, below).
- **Character checks in comprehension filters** (`hunterkai-flow::checks`). A condition only
  some characters pass proves which characters a filtered comprehension's element can hold
  (`"".join(c for c in name if c.isalnum() or c in "-_.")`). The predicates that prove
  characters are spec data (`character_checks`: `str.isalnum()` holds for letters and digits,
  `isalpha` for letters, `isdigit`, `isdecimal` and `isnumeric` for digits), called on the
  element itself with no arguments. Membership in a string or in a tuple, list or set of
  strings, and equality with a string, give the characters they list when the comparison
  itself writes them (`c in "-_."`, `c in ["-", "_"]`) or a module-level name only ever bound
  to one holds them (a constant string, or a tuple of constant strings). The value a local
  name holds proves nothing: a generator tests its conditions only when it is consumed, and a
  `:=` or a closure (`nonlocal`) may rebind the name between two tests. An `or` proves the
  union of what its parts prove, and nothing when one part proves nothing; an `and` proves the
  intersection of what its parts prove; a `not` proves nothing, so a deny test such as
  `c not in "/\\"` clears nothing. Fixed rules, vulnerability knowledge rather than library
  knowledge, decide what the characters clear:
  - path traversal, when they hold no `/`, `\` or `:`: the value is one path segment (a lone
    `..` stays accepted, as with `basename`). Cleared on the edge into the element;
  - cross-site scripting, when they hold only letters, digits and `_`: no quote or markup
    character. Cleared on the edge into the element;
  - SQL injection, when they hold only letters, digits and `_` and the value lands in a SQL
    sink's query text inside a quoted string literal or quoted identifier
    (`WHERE owner = '{owner}'`, `CREATE SEQUENCE "{name}"`), which it cannot end. This is
    decided where the sink fires, from the literal text before the value. The value must be a
    word the program shows: such an element, or text built only from such elements and
    constant words (a `join`, a slice such as `name[:16]` or a character such as `name[0]`, a
    branch merge, a parameter every call passes one, a function of the scan that returns one),
    with nothing else added to or stored into a list it joins or reads. The scan of the text
    gives up, and the sink fires, at a comment, a backslash, a dollar quote, a bracketed name,
    a prefixed string (`E'...'`) or a value whose text is not known. Outside quotes a word is
    still a column, a keyword or a table (`WHERE owner = {owner}` holds on every row when
    `owner` is `owner`), and it is reported;
  - never command injection, server-side request forgery, open redirects, code or template
    injection, or any other class: a program, a host, a redirect target or a name of code made
    of letters and digits is still the attacker's choice.

  A predicate on another value, a call that may run code of the scan, and an element that may
  be an object of a class or a module of the scan prove nothing. A check that proves nothing
  changes nothing: the element passes its input on, and a witness goes through it without a
  step of its own, so its text and cone signature stay those of the same flow without the
  check.
- **Replaced characters** (`hunterkai-flow::replacements`, `hunterkai-flow::path_names`). A
  program often makes a file name safe by replacing characters: `name.translate(TABLE)`,
  `re.sub(r"[^\w.-]", "_", name)`, `name.replace(/[^a-z0-9_-]/gi, "_")`,
  `name.replace("/", "_").replace("\\", "_")`. Such a name stays tainted, because what the
  program makes of it later may bring a separator back. Where a path is opened, the engine
  reads the whole path back from there, and the sink does not fire when all that a request
  chooses in it is names in places the program fixes. Only path traversal is judged this way.

  *What a call leaves in its text.* The calls are spec data (`character_replacements`: which
  argument is the text, what is replaced and what is put in). The engine reads the constants
  such a call is given and decides which of `/`, `\`, `:` and the dot the result can still
  hold. A character is gone when the call replaces every occurrence of it and puts none in: a
  constant text of that one character, a constant regular expression that matches it on its own
  (a character, a class, a run of one, or several with `|`; with the `g` flag in JavaScript), or
  a constant table that lists it on every way it was built. A chain of calls removes what each
  of them does; branch merges need it on every input. A replacement that is not a constant or
  refers to the match (`\g<0>`, `$&`), a count, flags given as an argument, an anchor, a group
  or a longer text (`../`) prove nothing. A table is a dict, so it counts only when the program
  uses it for nothing but such calls (`hunterkai-flow::unchanged`): any other use may change it.
  A library function the program replaces by an assignment (`re.sub = own`,
  `String.prototype.replace = own`) is not read.

  *Which paths are read.* A path is read through constants, built text (`+`, f-strings and
  templates, a constant `%` or `format` template), the calls above, the calls that give a part
  of a text (spec data, `text_parts`: `strip`, `lower`, `slice`, `split`, whose parts hold no
  separator, and `join`, which puts its separator between them), path builders (`os.path.join`,
  `pathlib`, `path.join`), merges, names, fields, parameters and the functions of the scan that
  pass a text on. The request's text may take no other way into the path: one that goes through
  any other call (a decoder, a template that is not constant, a callback), an argument given by
  its name, a collection that is joined or spread into a call, or an operator that may be
  anything is not read, and the finding stays. So the engine needs no list of what decodes a
  text or puts a separator back.

  *Where a name may stand.* A text the request chooses must hold neither `/` nor `\`, and may
  be empty. It is one name in a place the program fixes, except:
  - in the first segment of a path when it may hold `:`, since `d:name` names a drive there. A
    later part of `os.path.join` and `path.resolve` may start the path again, and `path.join`
    never does;
  - right after the root alone, and after a separator that starts the path when the chosen text
    before it is empty: `f"{folder}/{name}"` is `/name` then, where `os.path.join` starts again;
  - after a segment that may be `..` by the request's choice (`os.path.join(root, folder, name)`
    with dots in `folder`). One name that may be `..` and that nothing chosen follows stays
    accepted, as with `basename`, where the call uses one file;
  - anywhere, when it may be `..` and the call works on a whole directory (`shutil.rmtree`,
    `os.listdir`, `fs.rm`): it lists, copies, moves or deletes the directory above then. The sink
    rows say which callees do (`whole_directory`).

  A name that a library or a check proves harmless (`basename(name)`) counts as chosen where it
  follows such a segment or separator: the request then opens a file of its choice in another
  directory.

  A path that grows in a loop, a recursion or a callback is read with every number of steps, so
  names that may be `..` keep the finding there, and names without dots do not.

  *Texts without taint.* A text of the path that carries no taint is one of the program's own,
  unless text of a request may be in it on a way the taint graph does not follow
  (`hunterkai-flow::unfollowed`): it comes out of a list, a map or another object that a call
  without a row fills with such text (`parts.push(name)`, `folders.set("main", name)`,
  `setattr(place, "folder", name)`), or that a nested function fills under a key that is not
  constant, or it is what a method called on its type returns (`str.replace(name, "_", "/")`).
  Such a path is not read, and the finding stays.

  What this does not see: a library function that the program replaces in another way than by an
  assignment (`setattr(re, "sub", own)`, `Object.defineProperty(String.prototype, ...)`), and the
  fill character of a format specification (`f"{name:/>8}"`). A value of the program's own that
  is not known (a setting) counts as a text that is neither empty nor a separator alone. A
  character check in a comprehension filter (above) is not taken back when the text is decoded
  later (`unquote` of a text whose filter lets `%` pass).
- **Values a library checks** (`hunterkai-flow::checked_types`). A validation library converts a
  value to its declared type before the code reads it and refuses one that does not fit, so a
  value declared as a number, a UUID, a date, a `Literal` choice or a member of an enumeration
  holds no text a client wrote. Which types those are, the base classes of enumerations and of
  models, and the calls that put a value of the code's own in the place of a checked one are
  spec data (`checked_types`, for Pydantic). They count in two places:
  - a decorator rule with `except_checked_types` (FastAPI's routes) makes no source of a
    parameter declared with such a type;
  - a read of a model's field declared with such a type takes nothing from the object as a
    whole. What the code stores into the field still reaches the read. The object must be known
    to be a model from the code: a parameter declared as one, `self` in a method of one, the
    result of calling the model's class, a field another model declares as one, an element of a
    declared collection of models, or a merge of such values. Every subclass in the scan must
    declare the field with a checked type too.

  An enumeration with a `_missing_` method takes values it does not list, a plain or wrap
  validator returns a value nothing checked, `model_construct()` builds an object without the
  check, and `setattr()` writes any field: none of these is taken for checked. An annotation is
  believed, here as in binding: an object handed in against its declared class is not seen.
- **Values a web framework converts** (`hunterkai-flow::converted`). NestJS runs the pipes of a
  parameter before it calls the handler. The row of a parameter decorator says in `converted_by`
  what converts its value (spec data), and a parameter it converts is no source:
  - a built-in parsing pipe, named in the decorator (`@Param("id", ParseIntPipe)`) or for every
    parameter of a method or a controller (`@UsePipes(ParseIntPipe)`);
  - a `ValidationPipe` with `transform: true`, for a route or query parameter that the decorator
    names and that is declared as exactly `number` or `boolean`. It may also be named once for all
    handlers of an application (see the next entry).

  The library's own class has to be named, directly or by a name bound once, and the options that
  matter have to be literals in an object that nothing is spread or stored into, and that no
  function gets which may change it (`Object.assign(options, more)`); the libraries of the spec row
  leave their options as they are. A pipe of the program proves nothing, also when it inherits from
  a built-in one. Headers have no pipes.
- **Converters of a whole application** (`hunterkai-flow::applications`). A pipe named once for all
  handlers counts only where the code shows that it runs:
  - `app.useGlobalPipes(...)` is called on the very object that `NestFactory.create()` gave, in the
    function that creates it or in one that function hands the object to by name. The call stands
    before the application starts, and no condition, loop or early `return` lies between the two
    (`Function::conditional`). A setup function that nothing calls, or only a test, does nothing.
  - A provider under `APP_PIPE` stands in the `providers` list of the module class the application
    is created of, or of one that this class reaches through `imports`. An object that no module
    lists does nothing.

  An application is the part of the import graph that creates it. The pipe counts in that part
  when every application created there has it. An application without it that is created of
  something the scan does not know (a parameter of a shared start function, a module loaded by
  `import()`) may serve any handler: then the pipe counts nowhere. A function of a library that is
  given a module class, also in a list, in an object or as what a function gives back, may create an
  application of it without the pipe (`createHandler(AppModule)`). The spec row names the functions
  that create none, and a call that is given an application, or stands in the settings of a module,
  creates none either. What test code creates or names does not count.
- **Fields a validation pipe checks** (`hunterkai-flow::checked_objects`,
  `hunterkai-flow::filled_objects`). A parameter declared as a class of the scan (`@Body() dto:
  ReportDto`) with a `ValidationPipe` in effect holds an object whose fields passed the checks that
  the decorators of the class name (`fields` in the same spec row). The object stays a source. A
  read of a field starts no flow when one of its decorators leaves no text of the client: a number,
  a boolean, a UUID, an identifier of a fixed form, a date, or a member of an enumeration or a
  list, which exist before the first request. `@IsString()` proves a text and no object, no more.
  Without a pipe in effect the decorators do nothing and the field is reported.

  The object is followed through names, branches, captures and the arguments of functions of the
  scan, while nothing else that request data reaches can be it. Once request data may be written
  into it, all its fields are reported again. To find that, the engine goes back from everything
  such data is written into (a store under a computed name, `Object.assign()`, a call it does not
  follow that gets other request data too) to every object that may be the written one: through
  literals, fields, lists and maps the program makes, helper functions, getters and `this` of a
  method. An element or a field read out of a literal may be what a later call or a store under a
  computed name put there, or what a copied object or list holds (`{ ...job }.item`). A store under
  the name of a field (`ctx.dto.pages = value`) counts where a read of the field would not see it,
  and so does a write into the list a field holds (`add(dto.tags, tag)`), unless the field is
  declared as a number, a text or the like. A number or a text is no other name of an object, and
  what test code writes changes no object of the application.

  Without `transform` the handler gets the body of the request itself. Beside a parameter that is
  the request (`@Req()`), or a second one with the same decorator, the object counts as not checked,
  since the handler may write into it as `request.body`. A value that may be an object of more than
  32 checked classes counts as not checked too (`checked-types:max_checked_classes`).

  Not seen: request data that a library writes into an object it took in an earlier call, an object
  put into and taken out of something the program was given (a cache of a constructor's parameter),
  the body of the request reached in another way (a parameter decorator of the program, an injected
  request, the response), and a tag function that writes into a value of its template. A list of
  choices that handlers add texts of a request to while the program runs is not told apart from a
  fixed one.

  Left out, and reported: a field with a decorator the spec row does not know, and all fields of a
  class that has such a decorator itself or inherits from one that has; a field whose checks may be
  skipped (`@ValidateIf()`, the option `validateIf`), a pattern (`@Matches()`), the fields of a
  nested object, a copy of the object, a class known only as a type (`import type`, `export type`),
  a union or a part of a class, and every object that a pipe of the program sees as well.
- **Intraprocedural.** Values form a graph through operands, phi and select inputs, calls,
  field reads and stores. An object or dict literal holds its entry values and its computed
  keys (a key chosen from outside names a property, a column or a query operator). Stores link
  to later reads:
  - **local:** same base value and field name;
  - **per class:** `self.x` or `this.x` stored in one method and read in another;
  - **module-level objects:** an exported object's fields.
- **Overwritten fields** (`hunterkai-ir::field_stores`, `hunterkai-flow::overwrites`). A read
  of a field sees every store of it, whatever their order, except a store that a later store of
  the same function replaces first: after `self.name = raw; self.name = clean(self.name)`, only
  the cleaned value is in the field, and the raw one reaches the reads written between the two
  statements alone. The lowerers find such stores by following one object through a run of
  statements: the receiver of a constructor from its first statement, or an object that a
  statement builds and binds to a local variable (`job = Job()`, `const opts = {}`), when the
  function names that variable nowhere but in the statements after it in the same block. A store
  is replaced when every path from it that goes on reaches a later store to the same constant
  field, or the same string key of a dict or object literal, before other code may see the
  object. It is kept when, before that, the object is an argument, a returned or stored value or
  gets a second name, a method is called on it, a function that mentions it is created, a base
  class's constructor runs, an `await` or a `yield` runs, or it is read by a key that is not a
  constant. `if` statements are taken apart (a store on every branch replaces, a store on one
  does not); a loop, `try`, `with`, `switch` or `match` is not, so no store inside one replaces
  or is replaced for an object from outside it. `x.f += v` replaces nothing, since it keeps what
  the field held. The binder then checks, before the first round, what needs the classes of the
  scan:
  - the fields the function touched are plain: no method or property of a class the object may
    belong to, and in Python no class attribute that holds something other than a literal or what
    operators make of literals. Every place that reads or writes a field of the object counts,
    also one in a loop or a `try`, inside an expression, or as the target of a `for`. A key that
    is not constant may name any field of a JavaScript object, so it needs classes without a
    getter or a setter. A private name of Python is the same field with its class and without it
    (`__size` in `Job`, `_Job__size`);
  - those classes are known: every base is a class of the scan or Python's `object`, no
    decorator (in JavaScript, none on a member either), no metaclass, no getter or setter with a
    computed name, no method named by a number, no class body that reads its own variables
    through a builtin (`locals()`), no syntax error, and no method or class attribute that takes
    over attribute access, creation or deletion (`__setattr__`, `__getattr__`, `__new__`,
    `__del__`). A name that gives a class or a base counts with all its values, and one of them
    that is no name (what a call returns) may be any class;
  - no other code changes them (`hunterkai-flow::class_uses`). A class stays what its statement
    shows as long as the scan only calls it, extends it, compares it, asks about it
    (`isinstance`), reads its attributes, calls its methods, and names, imports or exports it.
    An attribute it is given by a name counts like its body (`Job.name = property(...)`,
    `setattr(Job, ...)`, also on `type(self)` or the `cls` of a class method). After any other
    use, the class is handed on to code that may change it, and its stores stay: an argument
    (`watch(Job)`), a stored or returned value, an item of a list that a loop walks, a Python
    text with its module (`"app.jobs.Job"`). So is the class a name stood for when a function,
    a nested function or another module gives that name another value (`global Job`,
    `jobs.Job = Patched`). The same holds for the classes of a module that is handed on, whose
    names are read or written without being shown (`jobs[key]`, `globals()`, `eval(text)`,
    `jobs.__dict__`), that another one replaces (`app.jobs = others`), that was not read
    completely (a syntax error, a JavaScript `with` statement, a Python `match [job]:` that the
    grammar takes for an annotated item), or that a text names where code may load it by that text:
    in Python any text of a program that loads modules by one (`import_module(name)`), in JavaScript
    a relative path and any text next to a dynamic `import()`. A second name for a module
    (`sys.modules["app.tasks"] = jobs`) counts where code imports or loads it by that name. A text
    that runs, the table of a function's variables (`locals()`) and a part that was not read count
    for the classes that the functions of their module define or import, too. A module loaded by a
    name the program does not show (`import_module("app." + name)`, `require(file)`,
    `import(file)`), or taken from those that are loaded (`sys.modules[name]`, `require.cache`), may
    be any module: code that hands it on, or what it exports as a whole, or reaches names of it
    without showing them, keeps every such store of the language. So does code that hands on a
    function which loads modules (`map(import_module, names)`), or runs a text that loads such a
    module (`exec("import " + name)`). A name that name resolution does not connect to its
    definition counts for every class that a module of the scan holds by that name: an import of a
    package of the scan by the name it is installed under, a module that exports another one as a
    whole (`module.exports = require("./jobs")`), a member of what a call returns
    (`require(file).Job`), a chain of modules longer than resolution follows. The class of an object
    (`type(job)`) is known for a method's own receiver alone. What code does to a class the program
    does not name counts for every class of the language: an attribute stored on `type(job)`, the
    members of a class that extends it, a property made outside a class body, an accessor defined on
    any object under a name the code shows, or on any prototype. So does JavaScript code that hands
    such a class or its prototype on (`watch(job.constructor)`). A file with a name whose spelling
    may hide which name it is (an escape in JavaScript; in Python a letter that is another one in
    the normal form of names, such as a wide letter or a ligature) keeps every store of its own and
    those of every class of the language. Test code does not count: it does not run in production;
  - the constructors that ran on the object kept it to themselves: they use it only for plain
    fields, base constructors and calls of methods that do the same, and a JavaScript one
    returns nothing else in its place. A call runs the methods the classes define by its name
    only while no class body and no other code puts another function there (`reset = other`,
    `Job.reset = other`). A call by a key that is not constant may run any method, and a Python
    method without a named receiver (`def reset(*args)`) may do anything with its object. Any
    other use lets the object go, whatever the statement does with it: a second name, the
    subject of a `match`, an exception, a nested definition that mentions it, in its body, a
    default or an annotation;
  - a Python constructor runs on new objects only, and an exception in it loses the object. That
    holds where the class is called and where a subclass's constructor calls
    `super().__init__(...)` before anything else holds the object, outside every loop,
    comprehension, `try` and `with`: the fields it touched before, those in the arguments of the
    call included, are plain, and a base constructor it called before kept the object. One other
    call of a constructor (`self.__init__(...)` in a method, `job.__init__(...)`,
    `super().__init__(...)` in a `try`, `super(Job, job).__init__(...)` for another object) keeps
    every store of the constructors of all classes related to that class by inheritance. When
    the class is not known (`service.__init__()`), it keeps those of every class whose objects
    may have a constructor that runs with what such calls give: Python refuses a call that leaves
    out a parameter without a default. A text that is the name of a constructor, ends in it after
    a dot or is built with a piece of it (`"__" + name + "__"`), and is used for more than a
    comparison, may be such a call with any arguments;
  - no Python code but the tests reads the variables of a function in a way the function does not
    show (`hunterkai-flow::frame_readers`): `eval`, `exec`, `locals` or `vars` by another name
    (`run = eval`, `getattr(builtins, "exec")`) or in an annotation, or the variables of a frame
    (`frame.f_locals`). One such place keeps every such store of the Python code of the scan.

  A store that passes all of this is no store of the field from then on, for API paths and types
  as well as for taint. Any other store stays one of the values every read sees. What this does not
  see: a library that Python code hands the class of an object without its name
  (`watch(type(job))`), by the subscript of an annotation (`size: TABLE[Job]`) or in the target of
  one without a value (`watch(Job).size: int`), a module that a Python module imports which was
  handed on, or something else that leads to a class (`Job.show.__globals__`), and changes it; code
  that the program does not show (`exec(file.read())`), but for the names of the module that runs
  it; the class a package of the scan exports as a whole, imported by the package's name and called
  by a name no module holds it by; a JavaScript accessor with a computed name on an object the code
  does not show to be a prototype; a constructor that runs again by a name whose parts show nothing
  of it (`getattr(job, prefix + name)`); and code that finds the object itself in the interpreter's
  own tables and reads a field there (`gc.get_objects()`, a library that reads the variables of the
  functions that called it).
- **Interprocedural**, with function summaries and context sensitivity by two phases:
  1. For each function, compute summary edges param → return and param → receiver field, each with a surviving class mask. Do this bottom-up over call-graph strongly connected components to a fixpoint, and also record param → sink facts.
  2. At call sites, apply summary edges: argument → result.
  3. **Phase 1:** propagate from sources along local edges, summary edges and return edges up to callers.
  4. **Phase 2:** from everything reached, propagate along local edges, summary edges and argument edges down into callees, never back up.

  This avoids unrealisable call/return paths. Taint stored into a heap slot (a field of an
  instance, a module-level name, an object a module creates) is context-free: any call may read
  it back.
- **Closures** run in the call that created them (`hunterkai-flow::closures`). A captured
  variable keeps the phase of the value it reads: data that entered the enclosing function
  through one call's argument stays bound to that call inside the closure, where it reaches
  the closure's sinks but never returns to the closure's other callers. What a closure returns
  from a captured variable comes back through a capture summary (the classes that reach its
  return value from that variable) only where the closure runs in its creating call:
  - a call of the closure in the enclosing function, or in a function nested in it;
  - a library call there that runs it as a callback (a callback rule whose callbacks' returns
    are the result, or the default rule of an unresolved call);
  - a call there of a function of the scan that runs it through a parameter (that function's
    higher-order summary says what such runs add to its return value);
  - for a closure the enclosing function returns (a factory), the same places in the function
    that called the factory, on the value it returned, from the factory call's arguments ("by
    enclosing call": one level).

  A function nested in the enclosing one that runs such a closure takes the captured variable
  on as a capture of its own, so callbacks nested in callbacks keep their flows. A variable a
  closure assigns (`nonlocal x`, an outer `let`) reaches the enclosing function's later reads,
  and is context-free like a heap slot: what one closure writes may come back through the
  enclosing function or another closure, whatever call ran the writer. A closure that may
  outlive its creating call in another way (a heap slot holds it, a function outside its creator
  returns it, or it is nested deeper than 64 levels) reads its captures context-free, as heap
  data. So does a closure that any call runs at a place other than those above, unless that
  call runs it through a parameter (or passes the parameter on) and its result reaches nothing
  in its function but the return values, which the higher-order summary carries back: a
  closure run through a field or an element (`opts.task()`), by a constructor, by a call matched
  by name, or through a parameter whose result also feeds a sink, a heap slot or another call.
  A call through a captured parameter counts as a run of that parameter in the function that
  declares it (`action(credential)` in the closure `attempt` nested in `def
  with_credential(credential, action)`) when `attempt` is nested directly in it, what the call
  returns reaches nothing in `attempt` but its return values, and every call those come back
  to runs `attempt` in `with_credential`'s call with a result reaching nothing there but
  `with_credential`'s return values: a call of `attempt` there, a library call there that
  runs it, or a call there of a function of the scan that runs it through a kept parameter.
  `with_credential`'s higher-order summary then carries what the call returns back to each of
  its callers, with the closures that caller passed, which so run in their creating call too.
  So a helper called with constants by a unit test and with request data by a route returns
  each caller its own data through the closures it creates.
- **Functions passed as parameters** run with their own caller's data. A call through a
  parameter (`fn(x)` in `def apply(fn, xs)`, or `xs.map(fn)` there) runs whatever function the
  caller of `apply` passed, while binding gives it every function any caller passes. When every
  value of the parameter comes from call sites of the scan, the argument and return edges of
  those calls carry only context-free taint, bound to the call: the functions' own sources reach
  `apply`, and `apply`'s own data reaches every function passed. Each call site of `apply` then
  gets the flows of the functions it passes itself, from `apply`'s higher-order summary: from
  each argument to the values that feed those functions' parameters, and from their return
  values to the call's result (a witness names the place in `apply` they run through). A
  parameter passed on to another function's called parameter composes that function's summary
  into its own, and a parameter called from a closure nested in the function counts as called
  there as the closures bullet above says. What the functions run return comes back to the
  call site at the `unknown` tier when a run goes through a library call HunterKai could not
  resolve (the default rule of section 4, which there fills a receiver too, since whether the
  function passed was a bound method is not known), never at the tier of the call site. A
  parameter a library fills, one a constructor call or a call matched by name passes values
  to, or one given more than 16 functions at a call site, keeps the context-free flows; a
  closure capturing the parameter without assigning it adds no value of its own. So a function
  a test passes never receives what production code passed along with another function, and
  the other way round.
- **Sinks.** A call (or store, or JSX prop) matching a sink atom fires when:
  - a dangerous argument carries the sink's class bit. A row names it by position or by name. A
    name means the keyword argument, or the key of a mapping spread into the call
    (`get(**options)`); in JavaScript, which has no keyword arguments, the key of an options
    object. A key of a mapping that is itself an argument in Python is data, whatever its name:
    `execute(text, {"query": term})` binds a parameter;
  - the `when` and `unless` conditions hold;
  - the position fits. For example, SQL taint must land in query text rather than a bind parameter, and SSRF taint must control the URL's scheme or host rather than only its path, query or fragment.

  String-building values (`Concat`) record the literal parts around each tainted part, which is
  how the position is decided. A URL's host is fixed for a tainted part when the URL starts with
  a constant `scheme://host/` or `/path` before it, or when the literal text since the last
  value before it closes the authority: a `/`, `?` or `#` at or after the place where an
  authority may begin within that text (after a colon that only scheme characters precede and
  the slashes after it, or else after the slashes the text starts with). An authority ends at
  the first of them, so in `f"{base}/v1/items/{x}"` or `` `${base}#section=${x}` `` the value
  `x` stays in the path or fragment whatever `base` holds, while `base + "/" + x` and
  `f"{base}{x}"` leave the host open (`base` may be `https:`). A lone slash does end an
  authority that constant text has begun: after a constant scheme and its slash, or at the start
  after a slash, any other character is in the authority or behind it. So `x` stays in the path
  in `f"http://localhost:{port}/{x}"` and `f"https://{host}:{port}/{x}"`, and also in
  `origin + "/" + x` when every value of `origin`, on each branch or from each return of a
  helper, starts with a constant scheme and names a host. A scheme's colon with no slash
  after it closes nothing: such a scheme has no authority, and what follows is its own text
  (`"javascript:openPanel('/items?id=" + id` runs `id` as script), or a host browsers still
  read after a special scheme (`https:host/`). A backslash counts as a slash where an
  authority may begin, as browsers and Node.js read it, but never closes one, as RFC 3986
  parsers such as Python's keep it in the authority. Constant text is read without the tabs and
  line breaks that URL parsers drop, and without the spaces and control characters that browsers
  and Node.js drop before a URL: `"/\t/" + x` and `" //" + x` start with two slashes, so `x` is
  the host. Once the host is fixed, every later part of the same text is in the path. Text after
  a value the analysis cannot read (a configured base, `CONFIG.base + "/items?id=" + id`) fixes
  the host only on an assumption: that the value is a base URL, whose authority the text closes,
  and not an opaque scheme such as
  `javascript:` or `data:`, whose own content the text would then be. Constant text before that
  value that already names a scheme and a slash after its colon (`https://`,
  `http://localhost:`), or starts with a slash, rules that out, and then nothing is assumed.
  Where a tainted part of a sink that needs the host lands in the path on that assumption, the
  ledger row `taint:assumed-base-url-prefix` (state `capped`) counts the sink values it
  decided; the findings are the same with or without the row.

  One slash after such a value does not decide it. In `f"{API_URL}/{x}"`, with an `API_URL` from
  the settings, `x` is in the path of a base address, and in the host only if `API_URL` is empty or
  only a scheme. That holds for an address that the operator chose, which the program must show
  (`hunterkai-flow::operator_values`): a constant, a variable of the environment, an argument of
  the command line, an entry of the settings object of a framework (`specs/python/settings.yaml`,
  `specs/js/settings.yaml`), or what the program makes of those and hands on in names, fields and
  calls. An address out of a database row, a session, a parameter that nobody fills or a call
  without a model may be one that a user saved, and the request stays a candidate, also when the
  address stands in an object that a function returns (`saved(id) ?? DEFAULTS`) or that is spread
  into another one (`{ base: API_URL, ...options }`). So does one that
  an inner function may put into a variable (`rows.forEach((row) => { base = row.url; })`), and one
  that a method gives which is neither the settings' own (`config.get("api")`) nor a library's that
  gives a text of the setting (`API_URL.rstrip("/")`): an object in the settings may be the client
  of a store (`config["STORE"].get("address")`). So does one read from an object that is the
  program's own on one way and another one on the next (`(row or settings).API_URL`, a function
  given both), or that is given fields whose names the code does not write (`{**settings, **row}`,
  `settings.update(row)`, `setattr(settings, name, value)`). Not seen is that another function
  writes such fields into an object (`_.merge(settings, row)`, `Object.defineProperty(settings,
  name, { value })`, `vars(settings).update(row)`, `app.config.update(row)`), that a property of a
  subclass takes the place of an address of the class above it, or that a call runs a function or a
  constructor which the scan does not connect with it (`map(Client, addresses)`, `new
  this(address)`, `connect.call(null, address)`): such a request stays Plausible. So does one with
  an address that `push` or `unshift` puts into a JavaScript list, where the code reads it in a loop
  or by its place (`for (const url of urls)`, `urls[0]`). And the environment and the settings
  object of a framework count as the operator's also where the program fills them under names that it
  does not write (`os.environ[name] = value`, `Object.assign(process.env, row)`, `app.config[name] =
  value`), so a request with a saved address that comes this way stays Plausible too. Where an inner
  function replaces an address that the code itself writes (`let base =
  "https://api.example.com"`), the request has no finding. An address counts as unknown that a
  function gets in an object of options (`new Client({ base })`), for other calls may run it with
  other options, except where an object of the code itself may stand in for them (`constructor({
  base = API_URL } = {})`, `(options or {})["base"]`). So does one that a getter or a `@property`
  gives, that a library reads out of the settings, or that is copied into another object
  (`dotenv.config().parsed`, a schema that parses the environment, `require("./settings.json")`, `{
  ...defaults, retries: 3 }`). A request with it stays a candidate although the operator chose it.

  For an address of the operator the program does not say which it is, so a request with such a URL
  is Plausible, with the condition "only if the value before the slash is empty or only a scheme"
  and the blocking cause `undecided-condition` (section 6). So is one with a host from the settings
  after a constant scheme (`f"https://{API_HOST}/{x}"`), and one whose slash comes from a helper or
  a caller. It stays a candidate when `x` comes right after the value, or after two slashes, where
  a host may begin; when the program itself shows that the value may be empty, a path or only a
  scheme (`base or ""`, `"https:" if secure else "http:"`, but not the default of a lookup, as in
  `get("API_URL", "")`); when request data may choose the host in another way too; and when the
  text is joined to a base address (`urljoin(API_URL, f"{PREFIX}/{x}")`), where an empty prefix is
  a normal one. So does a redirect: a browser resolves it against the page it comes from, where an
  empty address and a slash in `x` name another host.

  The position is followed through branch merges, awaits, the arguments a parameter receives at
  every call of its function and its default. At the URL positions (a URL's host or path), it is
  also followed into the results of calls that run functions of the scan only (not a library,
  a constructor or a method matched by name): such a result lands where the values those
  functions return land, each evaluated in its function with the parameters taking what this
  call passes them. So `get(service_url(host, item))` with a helper that returns
  `f"https://{host}/v1/{item}"` puts that call's `host` in the host and its `item` in the path,
  whatever other callers pass. At every other position a call result is a whole value, so a
  helper that returns a list or an object built around request data (`return [cmd + name]`,
  `return { ...data }`) still makes the whole shell line or the whole set of property names.

  At the URL positions a value inside built text is read on from the text before it
  (`hunterkai-flow::url_parts`), so a part that a helper or a branch adds is placed by its own
  text too. In `origin + item_path(id)`, with a helper that returns `"/items/" + id`, and in
  `origin + "/items" + (q ? "?q=" + q : "")`, the request value stays in the path or the query,
  while `origin + keep(id)` leaves the host open. Two values that `+` joins (`base + path`,
  which stays an operator when neither is known to be text, and which the IR marks as a sum) are
  read as text there as well. The result of any other operator is a whole value: Python's `%`
  may put its argument anywhere in a format that is not written, or held by a local name, where
  it is filled in, so `ITEM_URL % id` with an `ITEM_URL` of the module leaves the host open. The
  text after a value goes on from the end of every text the value may be: once a base URL that a
  helper returns, or a URL built step by step (`url += "&page=" + page` on some branches, or in a
  loop), has ended its authority, everything appended to it is in the path or the query. A name
  of a module or of an enclosing function is followed into what it holds, and a variable that a
  closure assigns into what the closure assigns.

  A field of an object is not read: the host stays open after `self.base` or `settings.api`, and
  request data in `self.url` may be anywhere in it, whatever the constructor stores there. Many
  things may give a field another value without a statement that shows it (`setattr`, a merge of
  options, a property, a callback that gets the object), so such a request is not held even
  when every address the program writes there ends its host.

  A text with fields that is filled in away from where it is written is read when the program
  shows every text it may be (`hunterkai-flow::filled_texts`): `ITEM_URL.format(id)`, with an
  `ITEM_URL` of the module or of another module of the scan, places `id` by the text around its
  field, for each text the name may hold. Spec data names the call (`fills_template`), and the
  fields must be plain ones (`{}`, `{0}`, `{id}`). The name of a module counts as unknown when
  something else may change it (`hunterkai-flow::module_names`): a star import in its module,
  `globals()`, `exec` or `locals()` there, a module object that is given to a call or read through
  `__dict__`, a write by the name into an object the scan does not know, which may be the module
  (`sys.modules[path].ITEM_URL = url`), and an object that is put in the place of a loaded module.

  Python's operator in `ITEM_URL % id` does the same for `%s`, `%d` and `%(id)s`. It gives the
  elements of a tuple and the entries of a dict written there one by one, and any other value as a
  whole to every field. The lowered operator is told apart only from `+`, so two more readings stay
  open: a text without a field is not read, since `/` with a path on its right may drop the text,
  and what stands after a result whose right side may be a number is taken to start the text, since
  `*` may repeat it zero times.

  A call inside such text is read on into the functions it runs only when it can give nothing
  but what they return (`hunterkai-flow::call_results`). A call is resolved to every function of
  the scan its callee may be, which loses no flow, but the callee may be something else as well.
  So the question goes back from the callee over everything that gives it its value: branches
  and defaults, every assignment of a name, the arguments of a parameter, the entries of an
  object, the methods and fields of a class, what a function returns. `origin + path(id)` is
  reported although every function the call runs starts its text with a slash when
  - `path` may be a function outside the scan (`plugin.path || itemPath`, a name an import may
    bind, a method that only a library's base class would have);
  - the object or class that holds it may be given another one (`{ path, ...plugin }`,
    `Object.assign(urls, plugin)`, `this[name] = options[name]`, `Client.prototype.path = f`),
    also by a call of a library or of nothing known, below;
  - a decorator of the scan is around the function or its class. A decorator of a library, such
    as `functools.lru_cache`, is taken to hand on what it is given;
  - the call may give nothing at all: the end of a function it runs can be reached (an `if`
    without an `else`, a `switch` or `match` without a default) or a `return` names no value, or
    the call is a link of an optional chain (`paths?.item(id)`). The text then goes on with
    `None` or `undefined`: in `f"{ORIGIN}{path(kind)}{id}"`, a `kind` that `path` does not know
    makes `api.example.comNone` of the host, and `id` goes on with it. As the reference of a URL
    join, below, nothing leaves the base in place. Two cases are reported although they do no
    harm: Python's `ORIGIN + path(kind)`, which raises, and a function that ends in a call that
    never returns (`abort(404)`).

  A call that runs no known function of the scan may store what it is given into an object, a
  class or a module it is given too. When a function comes with a name, only what is read under
  that name may be something else: the text right before it (`setattr(client, "path", f)`,
  `Object.defineProperty(urls, "path", { value: f })`), its name in an object literal
  (`mixin(urls, { path: f })`) or its keyword. Without one it may be anything the object holds,
  if the object comes first (`setattr(client, name, f)`, `install(urls, f)`); what comes after a
  function is taken for its arguments (`pool.submit(read, client)`). Not seen is a call that is
  given only the object (`install(client)`), or a name and a value of which the scan shows
  neither (`setattr(client, name, value)`).

  A parameter that collects arguments or that a spread argument fills is taken as a whole,
  and so is a value more than 8 merges, parameters and calls away from the sink's argument,
  a call result whose returned values take more than 256 steps to follow, or a sink value that
  takes more than 65,536 steps over all its callers, branches and parts: a step for each value
  looked at, each edge into one, and each part and each 64 bytes of a text.

  Taint written into an object after it was made may change any part of it, so such a value
  lands as a whole as well: a field stored into it (`target.hostname = region`), a call that
  writes into it as its receiver or argument (`Object.assign(target, ...)`, a function of the
  scan that stores into its parameter), seen at the value itself or at a branch merge, await
  or parameter on the way from the sink's argument that is the same object. The exception is a
  field that spec data says holds a later part of a URL (URL values, below).

  **URL joins** are spec data (`url_joins`): a row names a call that resolves a reference
  against a base URL, and which of its arguments is the base and which the reference
  (`urljoin(base, url)`, `new URL(input, base)`, Node's `url.resolve(from, to)`). The result of
  such a call is the reference when the reference is an absolute URL, the base's scheme with
  the reference's host when the reference starts with two slashes, and otherwise the base's
  scheme and host with the reference's path, query or fragment. So its taint lands where it
  lands in the reference read as a URL of its own (`"v1/items/" + id`, `"/items/" + id` and
  `"?q=" + q` keep the host fixed there as well), and where it lands in the base. A reference
  whose every text starts with a scheme and a host ignores its base, so what the base holds
  does not matter then. A row without a base names a call that hands its reference on in
  another form with every part of the URL where it was: the text of a URL object
  (`url.toString()`, `String(url)`, `parsed.geturl()`), a URL taken apart (`urlsplit(url)`) or
  text with characters escaped that delimit no part (`encodeURI(url)`). Where such a call also
  takes the parts of a URL one by one, the row says which part each element of a list or tuple
  literal is (`elements`), and they are placed as the parts a changed URL is given, below:
  `urlunsplit(("https", HOST, path, query, ""))` keeps its host, and
  `urlunsplit(("", "", path, "", ""))` does not. A join whose taint may also come from another
  argument, its receiver or a spread argument stays a value of unknown structure, as does every
  call no row names and a call that may run code of the scan.

  **URL values** are spec data too (`url_values`): a row names values that are a URL (`URL`,
  `urlsplit()`, Next.js's `request.nextUrl`, the URL objects of HTTPX, yarl and Starlette) and
  says which of their fields hold which part of it, which methods return it with some parts
  changed, whether it always has a scheme and a host that a slash ends (`absolute`), and whether
  its path, query and fragment come with the character that starts them (`delimited`). The row of
  a call that resolves an argument against the URL it gives names that argument (`location`). A
  path there ends the host, and an absolute URL ends it where its own text does, so what follows
  `request.build_absolute_uri("https://login.example.com")` may go on with the host. So
  - what is stored into the path, query or fragment of such an object, here or in a function it
    is passed to, stays there (`url.pathname = path`, `url.search = query`); a store into any
    other field, the scheme, the host, the port, the user information and `href` included, may
    choose the host. So may one under another name of the object: a branch merge, a closure that
    captures it (`() => { url.host = host }`), an entry of an object literal, a function that
    gives it back (`client.address().host = host`), or one it is passed to that reads by itself
    what it stores (`function point(url, req) { url.host = req.query.host }`), directly or
    through further calls. Such a store leaves no taint in the object itself, so the names are
    followed from the object on, and the finding starts at the value stored there. What a
    function stores from a parameter counts where that call passes request data for it, and what
    a function gives back is followed to the call that passed the object, or to each of its calls
    when the function had it from elsewhere. An object that a function makes around the URL is
    another one, whose other fields say nothing about the host (`describe(url).headers =
    headers`). Where only a call that may run another function, or state kept across calls, leads
    to the store, it is not proved, and the finding is about the object as a whole. An object
    that holds no other taint is not looked at.

    The names end where the object is put into a list, a map or a field of another object, or
    passed to a call that nothing resolves or whose spec rows say nothing about that argument. By
    the default rule of section 4 such a call leaves its arguments as they are. For a URL object
    whose taint would otherwise count as harmless, that is not enough, and the finding is about
    the object as a whole when the call is given request data besides, or the object it is read
    from (`_.set(url, "host", host)`, `route(url, req)`); when it may run a function of the scan
    (`point.call(null, url)`, `step(url)` for each step of a list, `events.emit("request", url)`
    after `events.on("request", point)`); and when request data is stored into what the list, the
    map, the other object or the call gives back (`for (const url of urls) { url.host = host }`).

    What holds the object is followed under its other names too, back to where the scan makes it
    or to the library it belongs to, and through what is read from it under the name that holds
    the object, or at any position of a list (`urls.push(url); urls[0].host = host`,
    `res.locals.target = url; res.locals.target.host = host`). So are a list that a method makes
    of the object (`[].concat(url)`), what a generator yields, a copy of what holds it
    (`[...urls]`, `{ ...options }`), here or in a function that is given the copy or gives it
    back, and a parameter that collects arguments (`...urls`). An object that a library makes,
    such as the request, is passed to most calls for another reason, so none of them is asked
    whether it writes into a URL the object holds.

    The methods of `console` are no calls that may write: their spec row says that they only read
    what they are given. HunterKai cannot tell another logger from a call that writes into the
    object. Given the object alone, it does nothing of the above; given request data next to it
    (`logger.info(url, req.query.id)`), or after request data was stored into a later part of
    the object, it counts as any such call does, since only stores that are seen show that the
    host was left alone. The finding, a Plausible one where nothing else leads to the host, may
    then be a false alarm.

    Some writes are not seen. A call that nothing resolves may write request data that is next to
    the object in one literal (`send({ url, host })`); a call that only logs the two or answers
    with them (`logger.info({ url, id })`, `res.json({ url, user })`) looks the same, and is far
    more common. Nor is a write seen by a call that is given an object of a library that holds the
    URL (`req.target = url; setHost(req, host)`), or into what such an object's method gives back
    (`session.urls.at(0).host = host`), what a getter gives (`client.address.host = host` with a
    `get address()`) or what a function wrapped by a library gives back
    (`memoize(() => url)().host = host`), or through JavaScript's `arguments`. Nothing can write
    into an object whose row says that it never changes (`immutable`), as those of Python's
    libraries, nor into text;
  - a method that changes parts by name (`parsed._replace(query=query)`) keeps the host when
    only later parts are given. A path given to a URL without a host starts the URL, where two
    slashes name a host, so it lands there: `urlsplit("/x")._replace(path=path)` and
    `parsed._replace(scheme="", netloc="")` are reported, as is a path given to known text that
    names no host (`urlsplit("https:")`). So is one given next to a host that may be empty: in a
    branch (`HOST if external else ""`), in what a helper returns, or by a default that no
    argument replaces. `host or DEFAULT` and `if not host: host = DEFAULT` give an empty host
    another value, so of the values a branch chooses from, only one written out as empty counts.
    The path's own text may still keep it from naming a host (`"/items/" + id`). Whether a URL,
    or a host given apart, that the analysis cannot read names one is assumed, and the row
    `taint:assumed-base-url-prefix` counts it;
  - the whole text read back (`url.href`) lands where the object does, and its origin, scheme or
    host carries nothing of an object whose taint is only in later parts;
  - a path, query or fragment read back is text the request may have chosen, so as a whole target
    it is reported (`redirect(url.pathname)` with `//evil.example`). With its delimiter it is in
    its part after an origin (`ORIGIN + url.pathname`), unless the request chose the scheme,
    since the path of `x:evil` starts with no slash. A path right after another value is behind
    the host only if that value is a base URL or a host. One that the analysis cannot read is
    taken for that (`process.env.SITE + url.pathname`, which the row above counts too), a prefix
    that a library gives included (`messages.get(lang)`). One it can read is not when it may be
    empty, a path or only a scheme: after `lang === "de" ? "/de" : ""` the path starts the URL of
    the default language, so that is reported. Branches, helpers, arguments, fields and the
    entries of tables and lists are read for that.

  A row also says for which classes a URL is the site's **own** (`own`): the page's address
  (`location`, `document.URL`) and the URL of the request a handler answers (`request.url` of
  Next.js, Flask and Starlette, Django's `build_absolute_uri()`). A browser took the host from
  that very address, so sending it there again, or to a later part of it, leaves nowhere:
  `location.href = location.href` is a reload, and `redirect(urljoin(request.host_url,
  "/login"))` stays on the site. A store into `location` starts a navigation, and the host read
  from it stays the page's. Of an object that can be changed (no `immutable` in its row), the
  above holds as long as request data was not written into its host, here, under another name of
  the object, or where the object is read again (`request.nextUrl`, also in a function that
  `request` is passed to): after `url.hostname = tenant`, `url.href` is another address. It
  holds for redirects and script URLs only. It is never proof against request forgery, where the
  client sends the request itself and names any host in it: `fetch(new URL("/api",
  request.url))` is reported. Nor does it cover a base the client chooses another way, such as a
  parameter or a cookie, a location given to `build_absolute_uri()`, or the address's path alone
  (`location.href = location.pathname`), which may start with two slashes.

  A URL may hold both kinds of taint: `base + "/items/" + id`, a request value resolved against
  the request's own URL, a URL object given its host and its path by two stores, a helper that
  one caller gives an address and the others a path. The finding is then about the values that
  may choose the host, so its **witness starts at them** and goes on through the text, the join,
  the object or the helper to the sink: what only fills the path or the query is no root cause
  of its own and is not shown as one. A value inside a called function never starts a witness,
  because the function may be entered from any other call; the call's result does, or the
  argument the value came from. Where a called function writes into the object, the object does,
  whatever else it holds, so that the witness shows the function's steps and checks. The chop
  still ends at the sink's own value, so a check of the finished URL counts. With more than 256
  such values, the witnesses start from the URL itself.
- **Sink conditions** are decided from the shape of the value they name, never guessed:
  - a condition about a field (`field: shell`) is false when the value provably has no such
    field: a function (a callback), a list literal, or a primitive (a literal, text built in
    place, a comparison, or in JavaScript an arithmetic operator; in Python `+` and `|` may
    join lists or dicts, so there the shape is unknown);
  - an `equals` condition is decided for a constant (a literal, branch inputs that all agree, a
    module-level name only ever bound to that literal) and is false for a function, a list or
    an object literal;
  - an `is_object` condition holds for an object or dict literal written in place and for a
    branch merge of such literals;
  - a `null` or `undefined` input of a branch merge (Python's `None`) is left out of a
    condition about a field and of an `is_object` condition, unless every input is one: such a
    value holds no field, and an operation that writes into it throws before it writes, so
    `let copy; copy ??= {}; Object.assign(copy, input)` copies into a fresh object;
  - a condition is undecided only for a value HunterKai knows nothing about: a parameter, a call
    result, a field read, or a merge of values of different shapes.

  An atom with an undecided condition is still a sink at that site, since the condition may
  hold, but its candidates are never reported as if it did: they stay Plausible with the
  blocking cause `undecided-condition` (section 6), and the sink step of the witness names the
  condition that could not be decided.
- **Field paths.** An atom's `field` names a place inside the argument: an entry of an object
  or dict literal, a field stored into the argument, or the argument as a whole when its shape
  is unknown. Built text, a primitive literal or a function holds no field, so a field-path
  atom never fires on a query string.
- **Positions and fields kept.** A literal's structure survives being passed along, so the
  program of an argument vector is never tainted by a later element, and one prop is never
  tainted by another:
  - in a list literal, the elements before the first spread keep their positions
    (`["git", *args]` holds `"git"` at 0), a spread of a list of known length keeps later
    elements away from the positions it fills, and in an object literal a later key replaces
    an earlier spread;
  - a field path is followed through branch merges, parameters (the argument of every call and
    the default), field and element reads, module-level names, captured variables, positional
    spreads (`create_subprocess_exec(*argv)` runs `argv[0]`; in `Object.assign(row, ...[a, b])`
    each element is an argument of its own, and an argument after a list literal in the call that
    ends before the position may stand there) and a parameter that collects arguments (`*args`,
    `...rest`, `**kw`: the argument at that place or with that name in every call); a returned
    element counts as clean only when it is clean in every return, and a value that a helper gives
    back and that also comes by itself is followed on both ways, whichever is met first;
  - a slice (`xs[1:]`, a starred target, a rest element after others) is a part of its value
    whose positions are not the value's, so it is taken as a whole;
  - a library call that adds to a list or dict in place (a propagator into it, such as
    `append` or `update`) is taken to add at the end of a list: positions its own leading
    elements fill keep them, and every other position, and every key of a dict, may hold an
    added value. A propagator atom's `at` says otherwise: `start` (`unshift`, `appendleft`)
    or `{arg: N}` (`insert(i, x)`, `splice(i, n, ...items)`) puts its `from` values, in order,
    at the start or at the index argument `N` holds, when that is a non-negative integer
    literal. A slice assignment with a literal start (`xs[1:1] = [a, b]`) puts the elements of
    a list literal at their positions the same way. An index that is not such a literal, a
    value of unknown length, a spread or more than 64 values may land at any position. The
    list's own elements keep their positions (an insertion before them shifts them; a read past
    the insertion point may see more than is there, never less);
  - a parameter whose every argument is a literal (or a merge of literals) gives each
    constant-key read of it (`props.title`, destructured props, `argv[0]`) only the matching
    entries of those literals, so a component's callback prop does not carry the taint of its
    title prop;
  - a call whose functions return only literals (or merges of literals, awaited literals and
    constants) gives each constant-key read of its result (`opts["limit"]`, destructured
    fields, `host, port = split(addr)`, also of the awaited result) only the matching entries:
    their own taint over return edges, and what the call's arguments put there over summary
    edges that keep, per argument, the classes reaching each returned entry (one level of
    fields, as for parameters). A call of a constructor, of a function returning anything else
    or of functions passed in keeps whole-object reads, and so does a call whose returned
    literal (or a merge on the way to it) also gets taint as a whole: a propagator writes into
    it (`update`, `Object.assign`, an append), an element store with a key that is not a
    constant or a slice assignment writes into it, or it is passed to a function of the scan.
    The same holds for the literals a parameter receives, and for a parameter that an element
    store writes into or that is passed on to a function of the scan;
  - a lookup by a constant key (`settings.get("archive")`: a propagator atom whose `key:
    {arg: N}` argument is a string constant) reads its receiver as the field read
    `settings["archive"]` does: a dict or object literal of the same function gives the
    entries that may hold the key and the fields stored under it, unless an element store
    writes into the literal or it is passed to a function of the scan (a library call that
    writes into it, such as `update`, still reaches the lookup); a literal a function returns
    or a parameter receives is read as the two bullets above say. Any other receiver, or a key
    that is not a constant, is read as a whole, and the default (`settings.get("archive",
    fallback)`) flows as before;
  - unpacking each element of a list or tuple literal in a loop (`for query, params in
    [(text, args), ...]`, `for (const [code, delay] of jobs)`), in the function that builds the
    literal or over a parameter whose every argument is such a literal, reads one position of
    each element: the entry at that position of each element that is a list or tuple literal
    holding only its entries, and any other element (a spread, a value of unknown shape, a
    literal a field is stored into) as a whole, so a bind parameter never taints the query text
    it travels with. A literal that also gets taint as a whole (as the bullets above say), an
    iteration value that gets taint another way (an element store, a field stored into it, a
    function of the scan it is passed to), a dict, whose iteration gives its keys, and the
    reads that would take their function past 4096 position edges in all keep the
    whole-element reads, so many loops over one large literal cost the loops plus the literal,
    not their product;
  - building an object of a class of the scan without a constructor of its own (a dataclass)
    puts each keyword argument into the declared field it names, so reading another field of
    the object does not see it; a positional argument, or a keyword naming no declared field,
    fills the object as a whole;
  - building an object of a class of the scan whose constructor comes from a library base
    class no spec models (a declarative ORM model) is an unresolved call (`unknown`): every
    argument fills the object that call builds, and only that object, so it travels with the
    object through returns, parameters and function summaries, and never reaches another
    object of the class. In the function that built the object, a constant-name field read of
    it (`job.command`, a destructured field, also of the awaited object) sees the keyword
    argument naming that field when the class or its ancestors of the scan declare it (or the
    entry with that key of an object literal passed alone), and what fills the object as a
    whole: positional arguments (the library constructor gives positions a meaning of its own,
    such as an exception's message), keywords naming no declared field, spreads, computed keys
    and the receiver. A read of a name the classes do not all declare as a field (a property,
    a method, `obj.__dict__`, a library's own view of the fields such as `obj.dataValues`) may
    give any field's value, so it sees every argument. A read by position (`a, b = obj`) sees
    the whole object, and so does every read when something else writes into the object as a
    whole (a propagator, a side effect of a function of the scan it is passed to, a callback
    the constructor runs) or when the literal passed alone gets taint as a whole or a stored
    field. Fields stored into the object later (`job.command = v`) reach its reads through the
    class's field slots, and the coverage ledger counts the call under the library base
    class's path in `unmodelled_calls`.
- **The program of an argument vector.** A row at the position `argv` with the field `0` runs the
  first element of a list, and the elements after it are arguments of that program. A list literal
  at the call shows its places (above). For a list built in steps, the engine looks back for the
  values that are certainly the first element, on one path to the call at least: the first entry of
  the literal it starts with, the first element of the left operand of `a + b`, what is put at
  position 0 (`cmd.insert(0, tool)`, `cmd.appendleft(tool)`, `cmd[0] = tool`), the first value added
  to a list that starts empty (added in a loop, by a comprehension or by a library call that
  collects what a callback returns, the one made from the first item there), and the start of a
  built text that is the first element or is split into the list. What stands in front counts as
  absent only where it may be empty: a list without elements, `None` and an empty text that a call
  or a default gives, what a condition may leave out in Python (`if slow: cmd.append("nice")`, from
  `conditional` of the function), and an entry that a filter may drop. A filter that asks only
  whether an entry is empty keeps every fixed text; behind any other condition, each entry may be
  the first. The first element is followed through merges, parameters, names, fields, slices,
  library copies (`list(cmd)`), and into the lists functions of the scan return (of a generator, the
  first value it yields), read with the arguments of that call. A propagator row says where the
  result of a library call starts: at the index an argument holds (`from_index`), or at an element
  that is not known (`reorders`: `sorted(cmd)`, `parts.filter(Boolean)`). Behind the second kind, a
  slice whose start is not known and the values of a mapping, no value is certain to be an argument,
  and all are reported without a condition. Request data that is the whole list or the whole command
  text counts too. A value found this way is reported like any other. Every other value of the class
  that reaches the list may be one of the arguments, so its candidates stay Plausible, with the
  condition "only if the value is the program to run, the first element of the argument list" and
  the blocking cause `undecided-condition` (section 6), and a candidate of the same construct and
  root cause without the condition is kept before it. A row at the position `argv` without a field
  names the program itself, and only a program read from a list (`spawn(cmd[0], ...)`) is looked
  back for there. A shell runs the argument behind its command option as a program text (`sh -c
  text`), so where the fixed texts of the list (also those that a call passes along with the request
  data) name a shell and, behind it in the same literal or in another one, such an option (alone or
  in a group, `-ceu`), and the literal that holds the option shows no fixed text behind it, the
  values of the list are reported without the condition. `su` and `runuser` count as shells, and so
  does a program named by the variable `SHELL` or `COMSPEC`; `cmd` and PowerShell run everything
  behind the option as one text. What the walk cannot tell keeps the condition: what an unresolved
  call makes of a list, a list shortened or reordered in place (`cmd.pop(0)`, `cmd.reverse()`), a
  value stored at a position that is not constant, a first yield of a generator that a condition may
  leave out, a loop that adds a value not made from its items (it counts as run), a program text
  with a fixed start (`"/srv/tools/" + tool`), and a program that starts another one or runs a
  program text of its own but is no shell (`sudo`, `ssh`, `python -c`). The walk visits at most 256
  values and 65,536 entries and edges; past either, nothing more is certain, and the bound's row
  (`max_target_visits`, `max_landing_steps`) says so. All the walks of a scan together take at most
  4,194,304 steps, where eight bytes of text count as one. The values of the lists that are left are
  reported without the condition, as if the engine did not look back (`max_argument_vector_steps`).
- **Doubled quotes in query text.** SQL writes a quote inside a quoted text as two of them, so a
  value whose quotes a program doubles (`name.replace("'", "''")`) stays inside the quotes around
  it, unless the database also reads a backslash as an escape: `\'` then becomes `\''`, an escaped
  quote and one that ends the text. Which of the two holds is up to the database and its settings,
  so request data that reaches query text only as such values is Plausible, with the condition "only
  if doubling the quotes does not protect the value in this database" and the blocking cause
  `undecided-condition` (section 6). The value must stand inside quotes of the character that is
  doubled (`'`, `"` or `` ` ``), read with the scan that finds words inside quotes (above): after
  text it cannot read, no value counts. Nor does one behind a statement in the same quotes
  (`EXEC('DELETE FROM t WHERE id = ...')`: a quote of any kind, or a word with a blank, `(`, `=`,
  `<`, `>` or `;` behind it), or in a text that `EXEC`, `EXECUTE`, `IMMEDIATE` or `DO` runs: there
  it may stand where no quote is around it. A function of the database that runs its whole argument
  as a query (`remote('...')`) is not known as one. The condition is about the whole query, so
  everything else in it must be known to hold no request data: every other value of the text, and
  every other argument of the call, is written in the code, comes out of a conversion (`int(row)`),
  or is built or chosen from such values, or is a value in quotes that are doubled in it as well.
  That a value carries no taint does not say so, because the taint graph does not follow every way
  of a text (`self.tests["name"] = ...` in another method, `flask.g`, `res.locals`, a setter, a
  `nonlocal` name). A list or an object of parameters must be written in the call itself. The
  arguments count because a driver that writes parameters into the text itself puts quotes around
  each, also where the value names one (`%(city)s`). A sink row whose call only makes a statement,
  or a part of one, which other calls run or give values (`text("... = :city")`, the methods of a
  query builder), says so (`values_later`): that statement must go straight to one call that runs
  it. The doubling must be the last thing that happens to the value (a slice may cut a pair in two,
  a text joined between its characters may part one, and so may the precision of a text it is put
  into, `f"{name:.20}"`, while `!r` puts quotes of its own around it) and happen wherever it comes
  from: on every branch, in every call of a function that takes it, in everything a function returns
  as it. That function must be the one that runs: one under a decorator does not count unless the
  spec data says that the decorator hands it on (`says: same-function`: `functools.lru_cache`,
  `staticmethod`), nor does a method that the program puts another one in the place of
  (`Texts.prototype.escaped = ...`, `setattr(Texts, "escaped", ...)`) or that its class defines
  twice. The calls that double are spec data (`character_replacements`: which argument is the text,
  what is replaced, as a text or as a regular expression with the `g` flag, and what is put in); one
  with more arguments than the row names, such as a count, says nothing. A query sink row whose
  database reads backslashes as escapes unless it is told otherwise says so (`backslash_escapes`,
  MySQL and MariaDB): there such a value is a candidate, except in a name in backticks, which has no
  escapes. A name that a function of the program quotes on its own (`'"' + name.replace('"', '""') +
  '"'`) is not judged: such a query is a candidate. A copy of a function made with arguments already
  in it (`functools.partial(find, name)`, `find.bind(null, name)`) is not seen as a call of the
  function, and a constant of a module counts as written in the code also when the program replaces
  it without a statement that names it (`globals()["OPEN"] = text`).
- **Names, not values.** A sink at the position `property-name` writes one property per name
  (`Model(**fields)`, `Object.assign(record, fields)`, `setattr(record, name, value)`), so only
  what chooses the names counts. An object or dict literal holds the names its keys write; the
  request chooses names in it through a mapping spread or merged into it and through a computed
  key. A `**fields` parameter holds the names its callers wrote as keyword arguments and those of
  the mappings they spread into the call. A loop over a mapping, and the calls a propagator atom
  marks with `own_keys` (`fields.keys()`) or `keeps_names` (`fields.items()`, `dict(fields)`,
  `Object.assign({}, fields)`), give its names. This is followed through branch merges,
  parameters, module-level names, captured variables and what functions of the scan return, and
  the witness starts at the value that chooses the names. What is written into any of these later
  adds its own names: a field written by its name (`fields.title = title`) none that the request
  chooses, `fields.update(data)` and `Object.assign(fields, data)` those of `data`, and a function
  of the scan that gets the mapping those it writes into its parameter. Where another value may
  be the same object (a second name, a parameter, a result), such a write into it counts wherever
  it stands: when request data may choose the names it brings, the mapping counts as a whole. So
  does a mapping that an object holds in a field (`this.fields`), and one that was written into
  and that an object or a list holds, or that a library call gets with a whole request body:
  they may write into it in ways the engine does not see (a getter, `this[name]`, a callback).
  A function that builds a literal and returns it makes another object at each call, so what one
  caller writes into its own counts for no other; one that is kept (a module-level name, a field,
  a decorated function) is the same for all. The engine tells the objects apart only inside a
  function, and only where it sees every use of them: a read or a write of a value, a copy, another
  name in the function, a `return`, the call of the sink itself. An object that anything else gets
  (another call, a list, an object, a field, a function inside) counts as if all callers had
  the same one, and so does one that is copied into a literal to which request data may then give
  names that the engine cannot tell (`copy[name] = value`). The sink must also store an object
  under a name as it is (`shallow` of the sink row: `Object.assign`, `Query.update`). A library
  that writes such an object by its names too, as related records, or does not say so, keeps the
  finding. So does `Object.assign` where the program imports Mongoose (`deep_with`) or the object
  written into is known to come from TypeORM (`deep_when`), whose documents and entities save the
  fields of an object under a name. Another library whose objects do so is not known to the row.
  Any other mapping that request data reaches counts as a whole, but for what such writes put
  into it: an object read from a store by an id of the request, by a call the engine could not
  resolve, stays Plausible when the code then fills two of its fields by name.
  A sink that writes the names of one field of its argument (`{ data: fields }`, the document of
  an update operator such as `{ $set: fields }`) looks at the value at that field, also in a
  mapping a function returns or one spread into the argument; an argument that is not made of
  such parts counts as a whole.
  A computed key counts unless it can only be a name the code wrote: one built around text of
  the code (`` `answer_${n}` ``), or one the conditions of its comprehension let through only
  when it equals a constant or is in a collection of constants (`if name in EDITABLE`: a
  literal, a module-level name, a class attribute, an argument, a copy or what a function of the
  scan returns). How the condition came out decides, so one that denies a few names (`name !=
  "id"`, `name not in PRIVATE`, `not name.startswith("_")`) or one side of an `or` limits
  nothing. Three things count only in a mapping that does not stand at the sink itself, because
  the engine cannot tell whether the request chooses a name there: a key that must pass another
  test (`hasattr(Model, name)`, a collection whose names are not known), what stands before a
  literal in a spread (`...(owner && { owner })`), which may only decide whether the literal's
  entries are there, and the names of later computed writes (`fields[name] = value`), which the
  graph does not keep.
- **Extra taint.** `also_tainted` names positions that must carry the sink's class as well.
  For a store, `base-key` is a key of a computed read the written object comes from, through
  branch merges, loops and the arguments a parameter receives at its call sites: `obj[a][b] =
  v` needs both `a` and `b`, and so does a recursive merge that passes `target[key]` to itself.
  A key listed from the very object it indexes (by a propagator atom with `own_keys`, such as
  `Object.keys(obj)`) only reaches a property that object already has, so it counts neither as
  the key written nor as a base key. Storing a tainted value into an object taints the object
  as a whole, so without this a merge that walks its target's own keys would look like one
  that walks the keys of its input. A key iterated from the very object written to
  (`for (k in obj) obj[k] = v`) only changes that object, so it is not a dangerous key either;
  it still counts as a base key, since an element of an array chosen from outside can be
  `__proto__` and lead a read to a shared prototype.
- **One finding per construct, class and root cause.** Several atoms may model one call (a
  query's text argument and the `text` field of a query config object). For each call, store
  or JSX element, class and root cause, the most specific candidate is kept: decided
  conditions first, then a hand-written atom over a naming heuristic, then taint seen at the
  atom's field path over an atom without one over a field path held only as a whole, then the
  atom with more conditions decided in its favour, then one that requires a position, then
  the stronger witness, then the smallest atom id. The others are named on its sink step and
  listed among its sink atoms. Across classes, a field path held only as a whole (the `$where`
  of a filter that is entirely request data) says nothing that an atom reporting that whole
  argument for the same root cause (operator injection through the filter) does not, so it is
  named in that finding instead of being a second finding for one mistake, unless that
  finding rests on a naming heuristic or an undecided condition it does not have.
- **Witnesses.** For each firing (sink, class, root cause), search backward over values that
  carry the class bit, preferring strict edges: a first round admits strict edges only, and
  each later round admits the next weaker tier only while a root cause is still missing, going
  on from what the earlier rounds reached (fewer stores into shared state win, then fewer
  non-strict edges, then shorter paths).
  The search stops at the first source on a path. Expand summary edges into the callee's path.
  Root causes are grouped by their atom id and by whether the source lies in test code
  (`FlowOptions::test_code_files`, which the engine fills from its test scope, section 1): a
  source in a unit test never runs in the application, so its witness never stands in for a
  production source of the same atom, and alternatives are counted within one group. A search
  tells up to 63 root causes of a class apart, which lets it end once each has its witness;
  production root causes come first among them. Root causes in test code only give findings in
  test scope, so they never drive a search a production root cause may reach: only the
  production ones decide when it may end, whether it tries weaker edges and whether a cut search
  is searched again, and the witnesses from test code it meets on the way are kept. A group only
  test code may reach is searched again only after the groups a production root cause may
  reach. A group whose witnesses all start in test code while the search was cut before a
  production root cause that may reach it is listed with the sinks left without a witness.
  Record each step's location and edge tier, the spec atoms used, and the sanitizers and guards
  on the witness's **chop**: the values on some path from its source to the sink that stays
  inside the functions the witness runs through (and the fields and module-level names they
  use) and uses no edge weaker than the witness's own weakest edge. A witness is judged by the
  code it runs through: a strict witness is not judged by values reached only through calls
  HunterKai could not resolve, and a check or a sanitizer on another path between the same
  source and sink is not listed, since it does not guard this one. The record names the atom of
  every sanitizer on the chop, whatever class it protects against. Beside the record, keep the
  calls that are a sanitizer for the witness's own class, without its sink (`near_sanitizers`):
  `explain` names those, and only they refuse a `no_class_sanitizer` claim. Count up to 8
  alternative witnesses.
- **Shared state.** A value stored at run time (by a function that runs per call, not by
  module-level code) into state kept across calls, a module-level name or a field or element
  of an object that a module body or class body creates (a session map, a cache), may be read
  back by another call: another request, or one that runs before the store. A witness through
  such a store is at most Plausible with the blocking cause `shared-state`, and the step that
  reads the value back says so. A witness that needs no such store is preferred, however long it
  is: the propagation follows these stores only once all other data has arrived. A witness
  through more than one is not followed: a root cause found only that way is counted in a
  `witness:max_shared_state_hops` capped row. Values that module-level code stores once, at
  import, are not shared state in this sense.
- **Witness cost.** Through unresolved calls, one source may reach most of a large program, and
  many sinks may share that source, so a chop that followed every path would grow with sinks
  times program size. A chop walks back from its sink inside the witness's functions, then
  forward from the source through what that walk marked, so it costs what the code the witness
  runs through costs. Searches know which root causes may reach a sink from one forward pass
  per class, which also stops at sources, so a search does not keep walking for a root cause
  that only lies behind another source. A finding keeps a bounded part of what stands on its
  chop, because one value may have thousands of checks and reach thousands of sinks: of the
  calls that are a sanitizer for its class the first 8, and of more than 128 checks the first 64
  places and the first 64 descriptions, in the order the finding lists them. The others are
  counted, and a digest of the descriptions left out is part of the finding's cone signature.
- **Bounds.** Every stage has a deterministic work bound (value visits, summary iterations,
  witness search steps). A bound hit is a `capped` ledger row or the `capped` blocking cause.
  A bound past which the analysis keeps a coarser answer instead of leaving work out (a whole
  object for its fields, a context-free flow, a check that proves nothing) writes a row named
  `coarser:<stage>:<bound>`, so that "results may be coarser here" reads apart from "results
  may be missing here"; see [Work bounds and their rows](#work-bounds-and-their-rows).
  The search for overwritten fields follows 64 fields of an object with 8 stores each, 64 reads
  of a store, 8 objects of a function, branches nested 24 deep, 64 methods of a constructor and
  4 million syntax nodes of a file. Checking the classes of the stores it finds takes at most 64
  steps for each value of the program, on average, and finding what the program does with its
  classes as many again. Past any of them a store stays visible to every read, with the row
  `coarser:lowering:field-overwrites` (functions). A path is read for the names a request
  chooses in it through 4,096 steps and a chain of 64 values, and the constants of one replacing
  call through 64 values, regular expressions of 1,024 bytes and tables of 1,024 entries; past
  any of them the finding stays, with the row `coarser:checks:character-replacements` (paths and
  calls).
  Lowering has bounds of its own, which each module counts (`Module::bound_hits`) and the
  ledger adds up over the scan. Past some a result may only be coarser
  (`coarser:lowering:<bound>`): `check-depth` and `check-leaves` (the formula of a
  comprehension's conditions, 8 deep with 32 leaves), `membership-test` (64 constants, 8
  parentheses and negations) and `string-parts` (a string of over 64 parts or 4 KiB of text
  built inside another one stays one part). Past others one may be missing
  (`lowering:<bound>`): `literal-bytes` (text of a JavaScript literal past 64 KiB), `scan-nodes`
  (the syntax read ahead for the variables a function declares and a loop assigns, and for the
  comments in a text), `type-annotation` (annotations nested over 32 deep, and in Python over 4
  KiB long or with over 8 metadata items) and `template-parts` (a Python template used so often
  that its text is not copied again).
  A scan has one witness budget, `max_witness_total_steps`, for all its witness searches: the
  main search and then the stored-values stage's write and read searches. Each takes a share
  of what the ones before it left (the main search half, each stored search at least a
  quarter; without the stored stage, the main search all of it), and what one does not spend
  passes on. Within a search, the budget goes in fair shares: each (sink, class) group may use
  what is left divided by the groups still to come, so early groups never starve later ones.
  A group's first search also stops at `max_witness_steps`, so the groups that need less are
  done first; a group cut before every root cause has its witness, by either bound, is searched
  again, with doubling steps, from what the others left, so only the budget leaves a group
  without a witness. The chops get the rest the same way. A cut search keeps the witnesses it
  found (the cheapest come first), a cut chop keeps what it found, and every cut that stands is
  counted and flags the candidates it touches. A crash in one file never stops the scan.
- **Sinks without a witness.** The budget goes to the searches in their fixed order and, within
  one, to the groups in their sorted order (class, then sink site), and nothing else decides a
  group's share, so the same tree gives every group the same share on every run and at every
  thread count. A group that ends without any witness has no candidate: the coverage ledger
  lists its sink in a `sinks_without_witness` row (path, line, class, sink atom) with the
  reason, `capped` (the budget ran out before or during its search), `shared-state` (every path
  from a source passes through more stores into state kept across calls than a witness
  follows) or `not-found`, and the scan summary counts them. Nothing reached by taint is
  dropped silently.

### Uploads into served directories

An upload is dangerous when the client chooses the name, and so the extension, of a file the
server then serves: an HTML or SVG file served from the site's own origin runs script there, and
a file under a directory the server executes from is code. The `file-upload` class reports such
writes, and only when the evidence for every part of that sentence is in the scanned code.

- **Served roots are spec data** (`served_roots`). A pack names the directories its framework
  serves to clients, in one of three ways: the directory argument of a call (`express.static(dir)`,
  serve-static, Starlette's `StaticFiles(directory=...)`, the default `static` folder next to the
  module that calls `Flask(__name__)`), a value that is a served directory itself (a Flask
  application's `static_folder`), or a directory every project of a framework serves
  (`public/` of a Next.js project, under the working directory, when a module of the scan imports
  `next`). A root may be marked `heuristic` when only some deployments serve it (a Next.js
  production server serves only the files present at build time); its findings stay Plausible
  with the blocking cause `heuristic-sink`.
- **Symbolic path values** (`hunterkai-flow::symbolic`). A path is a base followed by segments.
  The base is the working directory (a relative path), the file-system root (an absolute
  constant), the repository root (a module's own directory or file, through the `path_bases`
  rules: `__dirname`, `__filename`, `__file__`, `process.cwd()`, `os.getcwd()`), or a value a
  served-root rule names. Path builders are spec data (`path_builders`), each with an operation
  (`join` joins every part, `resolve` starts again at an absolute part, `dirname` drops the
  last segment, `normalize` keeps the path) and a form that says where its parts are: a call's
  positional arguments (`path.join`, `os.path.join`, pathlib's `Path(a, b)`), a method's
  receiver and arguments (`base.joinpath(name)`), the value a property is read on
  (`Path.parent`), or the two operands of an arithmetic operator one of which is a path object
  or such an operation itself (pathlib's `base / "static" / name`; arithmetic on a path object
  is no other operation). The engine evaluates a path argument through literals, text built in
  place (literal `/` splits segments, values stay inside their segment), module-level names
  and branch merges (each input an alternative, at most 8), and resolves `.` and `..` where the
  segment above is known text. A parameter is each value the calls resolved to its function
  pass it (each an alternative; a call matched by a method name only does not count), so a
  helper that writes into the directory its caller names is evaluated. A parameter of a
  function no call of the scan reaches (a route handler), an unmodelled call or anything else
  has no known base, so a path that starts there is never under a served root. A value joined
  onto a path is evaluated too; when only some of its alternatives have a known path (one
  caller passes a literal file name and another the client's, or `name or "upload.bin"`), the
  value itself stays one more alternative, so the path may still end in the client's name. So
  does a parameter that a call not followed here also reaches (a call matched by a method name,
  a library calling the function back). Each evaluation has a step budget; one that runs out
  reports nothing and is a `capped` ledger row (`served-paths`).
- **The sink.** A sink atom with `served` (file writes, `fs.rename` and `shutil.move`
  destinations, express-fileupload's `mv`, Werkzeug's `FileStorage.save`, `open(path, mode)`
  with a writing mode) fires when its path lies under a served root, with at least one segment
  after the root, and the last segment ends in a value that carries the class: the client chose
  the end of the name, and so the extension. A random name with an extension the server picked
  (`uuid + ".png"`, a choice between constant extensions) does not fire, and neither does a
  client-chosen directory followed by a constant file name. Sites that write under no served root
  are dropped before propagation. A candidate lists the served root and the path rules its path
  rests on as `rule` atoms.
- **Names chosen in a callback.** Some upload libraries ask an options-object callback for the
  stored name: multer's `diskStorage({ destination, filename })` calls `filename(req, file, cb)`
  and stores the file as `cb(null, name)` in `destination`. Callback rules look inside options
  objects (`callbacks: [filename]` names an entry of an object literal passed to the call), and
  a served sink may take its directory from an argument of the registration call that typed its
  callee (`served: {directory: {arg: 0, field: destination}}`). When that directory is a
  function (multer's `destination(req, file, cb)`), the directory is what the function hands
  its callback (`directory_callback: {param: 2, arg: 1}`: argument 1 of its calls to its
  parameter 2, `cb(null, dir)`).
- **What stays out.** Without a served root in the scanned code, a write cannot be tied to a
  directory the server serves: a write under a constant `/srv/app/public/uploads`, a
  `static/media` constant, `path.join(__dirname, "..", "public", "media")` in a module of a case
  with no static mount, or Django's `default_storage` (whose `MEDIA_ROOT` is served or not by
  settings and web-server configuration outside the code) is not reported, and those four corpus
  cases are expected misses. Finding them would take guesses from directory names, and a rule
  built on such guesses also fires on writes the server never serves: an archive unpacked into a
  plugin directory under each entry's base name, or any directory that happens to be called
  `public`. A directory a destination function hands on to another function before its
  callback, or a callback stored and called later, is not followed.

### Cross-site request forgery pointers

A browser attaches a site's cookies to every request sent to it, also to a form another site
submits. A state-changing route that trusts the cookie session can then be triggered from any
page the user visits, unless a CSRF token, a check of the Origin header or a SameSite attribute
on the session cookie tells the requests apart. Finding a control that is *absent* needs the
whole application, and the control may live outside the scanned code (a proxy, a gateway), so
the engine reports this as an **Assist pointer** (a `fact` claim at the Assist tier), never as a
finding. Protection that is switched off (`csrf_exempt`, `WTF_CSRF_ENABLED = False`, csurf's
`ignoreMethods`, lusca's `csrf: false`, Django settings without `CsrfViewMiddleware`) stays a
misuse finding of the local rules. The exemption of a single view is listed by default only
where the view, its class or its decorators show that it uses the browser's session: it signs
somebody in or out, it has a login decorator, or it reads the request's user, session or
cookies. Without such a sign, and for a view of Django REST framework, which checks the token of
a session's requests itself, it is held at Plausible. The exemption of a whole Flask blueprint
stays listed unless its views are in the same file and none of them shows such a sign. In this
version the Python rule, `py.csrf-disabled`, is held for review (section 6), so all its findings are
at most Plausible and none is listed by default.

The knowledge is spec data (`csrf` rules, per language family): the calls that set up a cookie
session and where they set its SameSite attribute (`express-session`'s `cookie.sameSite`,
`cookie-session`'s `sameSite`, the Flask application with its `SESSION_COOKIE_SAMESITE`
setting), the session reads that show a route trusts it (`req.session`, `flask.session`), the
calls that install token checking (csurf, lusca, csrf-csrf, csrf-sync, tiny-csrf, Flask-WTF's
`CSRFProtect`, Flask-SeaSurf), with the conditions on their options under which they do
(`lusca(options)` only when its options name `csrf`; a condition that cannot be decided at a
call holds), Origin and Referer reads, and the registrations of
state-changing routes (`app.post`, `router.delete`, `@app.post`, `@app.route(...,
methods=[...])` with a method other than GET, HEAD and OPTIONS).

A scan may hold several applications (a monorepo, a directory of examples), and one
application's controls say nothing about another's routes. An **application** is a weakly
connected part of the import graph: the modules one import connects, directly or through
others, in either direction (an entry module and the routers, middleware and helpers it
imports). `hunterkai-flow::request_forgery` reports a pointer at a route registration when, for
its language family, the application of the registering module sets up a cookie session, a
function the route registers (its handler or a middleware of its chain) reads the session, and
the application has no token-checking call, no Origin read (also the header's name as a string
constant), no mention of a SameSite setting and no SameSite option on a session call (an option
it cannot see, such as options passed in a variable it cannot follow, counts as set; `false`
and `"none"` do not). A SameSite setting named in a part of the scan that sets up no session
counts for every application of its family: it may be a settings module an application loads by
name (`app.config.from_object("config.Settings")`), which no import edge shows. The pointer
lists the session, session-read and route rules it rests on as `rule` atoms. Everything leans
towards silence: a session read in a helper the handler calls, a session configured outside
the scan, or a route registered through an abstraction the packs do not model gives no pointer.

### Stored values

A value a request writes to a database comes back with every later read of that row, in any
handler and for any visitor: rendered there without escaping, it is **stored cross-site
scripting** (`xss-stored`). The engine models the store from spec data (`stored_writes` and
`stored_reads` rows, `hunterkai_specs::stores`) and never proves it, so every such finding stays
Plausible with the blocking cause `modelled-store` (section 6). `hunterkai-flow::stored` runs
after the main witnesses, on the same graph:

- **Writes.** A write row names a call that writes fields (keyword arguments name them:
  `Model.objects.create(body=...)`; or the entries of an object argument, at an optional field
  path: `Model.create({ body })`, `prisma.post.create({ data: { body } })`), a call that writes
  a model object as a whole (`obj.save()`, `session.add(obj)`), a call that persists every
  object the calling function changed (`session.commit()`), or a call that only builds an
  object in memory (`Comment(body=...)`, `new Comment({ body })`, `Model.build({...})`). An
  object write takes the fields its builder set and the fields the function stores into it
  (`comment.body = ...`). An object's model comes from where it was made: a builder, or a read,
  found by walking back through merges, awaits, elements, module-level names and method chains
  no row models (`Model.findById(id).exec()`). An object whose entries are not known (the
  request body, a parameter) writes every field of its model but the server-chosen ones
  (below). A written field counts when its value carries request data that no HTML sanitizer
  cleared, and the main witness search ties it to its source; each written field has a
  witness of its own.
- **Server-chosen fields.** A write whose object's entries are not known
  (`Model.create(req.body)`, `Model(**data)`) writes every field of its model except the ones
  the model declares as chosen by the server: fields whose value a request writing the object
  cannot make text of its own. `stored_fields` rows say which declarations do that: a field
  declared in a model class by a call a `declaration` row matches, with its conditions (a
  Django auto field, a UUID primary key with a default, `auto_now=True`, a SQLAlchemy primary
  key whose type argument is an integer type: `path` conditions match a value's API path); an
  entry of the attributes a model `definition` call declares whose options match
  (`primaryKey: true` with `autoIncrement: true` in `sequelize.define(name, attributes)`, or
  `Model.init(...)` on a class); and the fields a library adds to every model and sets itself
  (`implicit`: Django's `id`, Sequelize's `id`, `createdAt` and `updatedAt`, Mongoose's `_id`,
  `id` and `__v`). Being a primary key is not enough (a slug or text key is what the request
  wrote), and neither is a database default (`server_default`), which applies only when the
  INSERT leaves the column out. A field the model declares itself without such a marker
  replaces an implicit one of its name, and a condition that cannot be decided does not hold.
  A write that names a field writes it, server-chosen or not.
- **Models.** Writes and reads pair by model: a name in one language family and one
  application, read like the route inventory reads the model of an object read (the name a
  receiver chain starts from, the receiver's last field for `prisma.post`, the first argument
  of the call a receiver chain comes from, an argument, or the callee of a constructor), where
  a name that refers to a class of the scan is that class's own name. The route inventory names
  its object reads with the same helper (`stored::Models::model_name`, through the program
  view) in its display form, which shows the name the code reads the model through: an import
  alias stays the alias, a parameter is named by its own name, and an argument by the name its
  chain starts from (`get_object_or_404(Note.objects.using(REPLICA), ...)` reads `Note`). An
  **application** is the one the CSRF pointers use (section 5, cross-site request
  forgery pointers): the modules one import connects, directly or through others. So two
  unrelated applications of one scan (a monorepo, a directory of examples) that each have a
  `Comment` model do not pair, and neither do route files of one application that share no
  import (each opening its own client of one database). A name is not proof of one table, which
  is one more reason the store stays modelled.
- **Reads.** A read row names a call whose result holds a model's objects (one object, a list,
  a query set, a promise of them, or a field of the result, such as `rows` of
  `findAndCountAll()`); the route inventory's object reads are reads too. A forward walk from
  each read follows the values that still hold those objects: elements and iterations, awaits,
  merges, slots, calls no row models, the parameters of callbacks a library calls with them
  (`rows.map((row) => ...)`), and the parameters of functions of the scan when every call
  passes them such objects. A field read of such an object whose name is a written field of the
  model (or any name, when a write wrote every field) is a **stored read**. So are reads of
  `self.field` or `this.field` in the methods of a model that is a class of the scan. Another
  field, a method, or the object as a whole is not.
- **Sinks and witnesses.** The stored class is propagated from the stored reads, and the sinks
  of reflected and DOM cross-site scripting fire for it with their own conditions and
  positions. Each read witness is joined to the best write witness of each root cause that
  wrote its field: the candidate's evidence runs from the request source to the write, through
  a step at the write ("written to the database by ...") and one at the read ("read back from
  the database by ...; the store between the write and this read is modelled, not proved"), to
  the sink. It lists the write, builder and read rows it rests on as `rule` atoms. One candidate
  is kept per sink construct and root cause.
- **Finders read database data.** An object read by a key the request supplies
  (`Model.findById(req.params.id)`, `prisma.post.findUnique({ where: { id } })`,
  `Model.objects.get(pk=pk)`, `session.get(Model, key)`) is what the database holds, not the
  key: the finders of Mongoose, the Prisma client, Sequelize, Django and SQLAlchemy send the key
  and the filter as query parameters, and their sanitizer rows say so for every class, file
  uploads included (a file name read from such an object is not the client's choice). So a
  field of such an object rendered as HTML is not reflected cross-site scripting from the key;
  the stored stage decides whether a request wrote it. Finders that also write
  (`findOneAndUpdate`, `get_or_create`) are not among them. The same holds for SQLAlchemy's
  `update()` and `delete()` statements, whose criteria are bound parameters too, so the
  statement and the rows it returns carry what it writes and nothing it compares. Object
  storage differs, because the store itself may be the requester's: a bucket name is global,
  and an account or container URL can point anywhere. So the `python/object-storage` pack
  does not clear anything on a content read. S3's `get_object()` (boto3 and aioboto3) passes
  on its client and `Bucket`, and Azure's `ContainerClient.download_blob()` its container
  client, but not the key that chooses an object of that store. A read through the handle of
  one object (Cloud Storage's `Blob.download_as_bytes()`, Azure's `BlobClient.download_blob()`)
  keeps the default rule, since the handle holds its key and its store together.
- **Bounds.** Every check of a call, walk back to an origin, step of a forward walk and look
  at a model's declarations counts against `max_stored_visits`, and so does each class,
  module-level binding and call of the index built once per run to find each model's
  declarations and methods; at most 4,096 write groups and
  65,536 stored reads are kept; the stored propagation has `max_propagation_visits`, and the two
  witness searches spend from the scan's one witness budget after the main search (the write
  search half of what is left, the read search the rest). A bound reached is a
  `stored:<bound>` capped ledger row, and the stage reports what it found until then.
- **Ledger.** The `stored` layer row is `ran` (or `capped`) with the visits spent as its work,
  or `skipped` when the scan has no stored-write rows or no sink that renders HTML. When it ran,
  four rows count what it modelled, so that a scan with no stored result says where the chain
  stopped: `stored:write-groups` (the (write call, row, model, field) groups the rows matched),
  `stored:request-writes` (those whose values carry request data, with a witness from a source),
  `stored:reads` (the stored reads) and `stored:pairs` (the write groups and read groups of one
  model and field: the stores modelled).
- **What stays out.** A write through raw SQL text or a key-value store, a Django
  `ModelForm.save()`, a read whose values are copied into another structure before a field is
  read (`values_list(..., flat=True)`), a model passed to a generic helper as a parameter, and a
  stored value rendered by a template file (template files are not analysed) or returned from a
  view as its response body (not a sink in this version) are not modelled. Server-chosen fields
  declared outside the code (a Prisma schema file) are not known, so a whole-object write of a
  Prisma model may write any field; neither is a key whose type only an annotation gives
  (`id: Mapped[int] = mapped_column(primary_key=True)`), which such a write may write too.
  The shipped rows cover Django, SQLAlchemy and Flask-SQLAlchemy, Mongoose, Sequelize and the
  Prisma client.

### Undecided checks

`if not is_safe_url(target): return` decides whether `target` goes on to a redirect. HunterKai
sees the check and cannot tell whether it refuses every harmful value, so it cannot tell whether
the flow behind it is a vulnerability. Such a finding is Plausible with the blocking cause
`undecided-condition`, and its condition names the check: "only if the check
`is_safe_url(target)` (app/views.py:52) lets a harmful value through". No check drops a finding
or clears a flow, no finding changes its id, and one that is weaker for another reason already
keeps its tier and its cause. The text report prints the condition under the tier, and the sink
step of the evidence chain carries it in every other format, in `explain` and in the app. The
text of a check quotes the scanned code, without what longer strings in it hold.

A worthless check must not hide a real finding, so a check counts only when both hold:

- **It decides.** The next step of the flow runs only on one outcome of the test: it stands in
  that branch, or the other outcome left before it (`return`, `raise`, `throw`, `continue`,
  `break`, or a call the spec data says never comes back, such as `sys.exit`), or gives the
  value another content. A call whose result nobody uses decides when every function it runs
  raises on a test of the value.
- **It looks at what the value holds**: equality with a text, membership in a collection, a
  prefix, a suffix, a part of the text, a pattern, a test for a number, or a function that gets
  the value and whose answer is tested. A function of the scan is followed: every way out of it
  that gives the needed answer must stand behind such a test, and one that only takes the value
  apart (`host_of(url) in HOSTS`) is read like the part it gives. A function of a library counts
  when the flow needs a true answer and the code does nothing else with it; before a request to an
  address only one that tests a signature does (see below). What an opened file or a found row gives
  is read afterwards, and says only that there is one.

These say nothing, and a finding behind them stays as it is:

- a test for truth, `None`, emptiness, a length or another size, a type other than a number, the
  existence or kind of a file, or whether and how often a value was stored or came (a cache, a
  counter, a rate limit);
- an excluded text or list (a deny list) that leaves a harmful value, or that the engine does not
  know;
- a check of the scan's own code that refuses the addresses inside a network before a request (see
  below);
- a file extension or a type of content for a path traversal; a scheme, or a pattern any host
  matches, for a request forgery or an open redirect;
- a check of another value, of a piece of the value (`hostname.split(".")[0]`), of a cleaned copy
  while the value itself goes on (`basename(name) in NAMES` before `open(name)`), or of the text
  before it is decoded or cut, except one that found it in a list, because it is one of that list
  whatever is made of it later; a check after the sink; and one of an attribute, an entry or a
  variable that may be written again before the sink reads it;
- what a function makes of the value, compared with a text (`kind_of(url) == "image"`), and the
  value compared with its own other form (`normpath(name) == name`), except for a name that is
  its own last part (`basename(name) == name`);
- a function under a decorator, unless a `same-function` row says that the decorator leaves its
  answer and its exceptions as they are; a method found by its name alone; and a promise nobody
  waits for;
- what the user who is signed in answers (`principals` rows, section 11), also when the question
  holds the value (`current_user.can("ping", host)`): the answer is about the user, and whoever has
  the role may send any value;
- a test both of whose outcomes lead to the sink.

Two values of one request say nothing about each other either when the attacker chooses both. A
link chooses neither the host its request is sent to (`own-host` rows) nor any other header, so a
redirect target whose host is compared with one of them stays behind a check; the client of a
request the server passes on chooses them all.

**Spelled-out tests are tried.** When the code writes the text or the pattern of a test, a few
harmful values of the class are put to it (`deciding/harmful.rs`): `../../../etc/passwd` for a
path, also with backslashes, which separate directories on Windows too, another host with and
without a scheme for a redirect, and for a pattern values made to fit it (`deciding/patterns.rs`):
the hosts that only look like the domain it names (`example.com.attacker.example`), and a harmful
value behind the text it begins with (`uploads/../../../etc/passwd`). When one passes, the test
does not count: one that refuses only `/` in a file name leaves `..\..\x`. Several tests on one
way refuse together what each of them refuses.

The text or the pattern may stand in a name, an attribute of a class or a module, or an entry of
a table that is written once (`deciding/texts.rs`). One that comes from outside of the code, from
a setting or the environment, stays unknown: a value that must start with it, end with it or
match it has passed a check, because whoever set it may have set the right one, and one that must
not says nothing. A text the code writes in a way the engine does not follow, and a pattern it
cannot read, are no check either.

**Ways around.** A witness is one way to a sink. From the sink the analysis walks back over the
edges a witness may take and keeps the tests each step stands behind; when any way gets back to
the root cause without a check that counts, the finding stays as it is. The same holds for
findings of one root cause that need both outcomes of one test.

**Where the tests come from.** The lowering keeps no control flow. The worker that parses a file
writes a table of its tests, the code that runs only on one outcome of each, and what every
function returns (`hunterkai_core::decisions`, written by `hunterkai_misuse::decisions_of` with
the same reading of branches as the settings rules). It holds places and short texts, with
detected secrets masked and the contents of longer strings left out; the main process parses
nothing. The walk that writes the table gets 5 s on one file. An ordinary file of any size takes a
small part of that, but code can be written so that the walk looks at the same place very many
times. Past the 5 s, or with more tests than one table holds, the table is cut. A test that stands
in no table changes no finding.

**Spec data.** `value_checks` rows (`specs/*/value-checks.yaml`) say what a function or a
property of a library tells about its value: `says: prefix`, `pattern`, `host`, `size`,
`signature`, `nothing` and others, with the arguments that hold the value and what it is compared
with; whether its result is always true (`always-true`); which decorators change nothing
(`same-function`); and which functions give back a way to run the function they get
(`runs-function`, section 4). A `path_builders` row with `normalizes: true` resolves `..` as it
joins (`path.join`).

**Checks that refuse internal addresses.** A server that requests an address somebody gives it may
first refuse the addresses inside its network: with `ip_address(host).is_private`, a list of names
and networks, or a pattern of blocked beginnings, in the handler, a function, a class, a validator or
a middleware. Such a check never holds a finding and never takes one away: the request keeps the tier
it has without the check. Whether the check is complete depends on many things at once: on names that
are looked up again for the request, on every address of a name, on redirects, on all internal ranges
in both versions of IP and on how the client reads the URL. The engine judges none of them. The same
goes for a transport or an adapter that the scanned program writes itself, and for every function that
the engine cannot follow to its code: one of a library (`if not is_public_host(host): abort(400)`),
one that a library runs or wraps (`await asyncio.to_thread(is_allowed, url)`, `partial`, `memoize`),
and a method of an object whose class is not known. For every other class such a function counts when
the flow needs its true answer; before a request it does not, so an allow list that is asked through
one of them (a query of a database, say) holds nothing either. HunterKai does not judge checks of
internal addresses yet.

Two kinds of tests do hold a request at Plausible. One is a comparison that the engine sees, above all
one of the host with a list of allowed hosts: `host in HOSTS`, `HOSTS.includes(host)`, a key of a
table, and, for a list that the code spells out and never adds to, `any(...)`, `all(...)`, `.some(...)`
and `.every(...)` with a function written in the call that compares each element with the host, or the
end of the host with `"." + element`. The other is a signature over the address, or over the token the
address is taken from: a `signature` row names the functions that verify one or compare two codes
(`hmac.compare_digest`, `crypto.timingSafeEqual`, `crypto.verify`). The engine does not ask whether
the code was made with a key, so a plain digest compared like that holds the request too.

A list is not always one that somebody wrote. A program that remembers the answers of its own check in
a table or a set (`if host not in checked: checked[host] = is_allowed(url)`, then `if not checked[host]`)
looks like one with a list of allowed hosts, so its request is still held at Plausible although nobody
judged the check. HunterKai does not tell the two apart yet.

The finding says at the end of the note of its last step where the code looks at the address: "before
it, the code looks at the address with `is_inside(url)` (app/feeds.py:12), and HunterKai does not
judge whether that keeps internal addresses out". Named are at most two tests, the nearest first, that
ask something about the address, its host or what a library says about either, and calls of functions
of the scan that raise on such a test. They need not be about internal addresses: a test of how the
address begins or a look into a cache is named too, and the words claim nothing else. A test of the
length or the type is none. One in a branch that the request does not stand in is not named, because
the request is reached without it, and neither is one the engine does not see, for example in a
validator of a library. Two kinds of branches are not read as such: a `case` of a `switch` or `match`,
and an `if` whose condition could check nothing, such as `if (req.query.k)`. A test in one of them can
still be named for a request on the other way. The name changes neither the tier nor an id. It is no
new field: every report shows it with the last step, and the hand-over, `hunterkai check` and the app
say that the test is not judged.

**What stays listed although it is checked**: tests in `switch` and `match` statements, `assert`,
loop conditions, comprehension filters and callbacks of `filter`, `some` and `every`, except for a
fixed list of hosts before a request (see above); flags that
are set on one outcome and asked later; validators given as middleware or callbacks, those that
check a whole object or a field of their own object, and those of a library that raise or that
answer with the problem; functions under a decorator of the scan; numbers compared with
`parseInt(x)`; attributes of what a library makes of the value, such as the `is_private` and
`is_global` of an IP address, because no spec row says what they tell; a signature compared with
`!=` or `!==`, which reads like any two values of one request, while a library function that
compares the two counts (before a request to an address only one of a `signature` row); and a check
of a decoded copy while the value itself goes on. **What is
held although it may be real**: a flawed test that does look at the content (a redirect to
`/\host` passes a test for a leading `//`, and browsers may read it as another site); a prefix or
a pattern of the settings that is not strict enough (`https://example.com` without the slash that
ends the host); and, for every class but requests to an address, a library function whose true answer
is needed, whatever it looks at. A method of an object that a library keeps or loads for the project
counts like one, because the engine does not know the object's class: `g.user.can("read", name)`, or
the same asked of a user from a query.

### Work bounds and their rows

Every work bound of the flow analysis has a name, a stage and an effect
(`hunterkai_flow::bounds::Bound`), and reaching one writes a layer row in state `capped`. The
effect says how to read the row:

| Effect | Row | Past the bound |
|---|---|---|
| stops | `<stage>:<bound>` | The stage ended before its work did. What it found until then stands, and its main row (`bind`, `taint`, `witness` or `stored`) says `capped` too. |
| truncates | `<stage>:<bound>` | A list was cut or a look-up ended: what lay past it is left out, so results may be missing there. The main row stays `ran`. |
| coarser | `coarser:<stage>:<bound>` | The analysis went on with a less precise answer: a whole object for its fields, a context-free flow, a check that proves nothing. No finding is lost. The main row stays `ran`, and SARIF gives the row as a note instead of a warning. |
| assumes | `<stage>:<name>` | Nothing was cut: the analysis relied on an assumption about a value it cannot read. The one row of this kind is `taint:assumed-base-url-prefix` (see the URL positions above). SARIF gives it as a note that says what was assumed. |

A row's `work` is how many distinct places the bound was reached at: functions, calls, values,
classes, modules or paths, one kind per bound, or work items left out. It does not depend on how
often a memo answered, on the order of the work or on the thread count. A row never changes a
finding: the same bounds cut with or without it.

| Stage | Rows |
|---|---|
| `lowering` | coarser: `field-overwrites` |
| `binding` | stops: `max_program_values`, `max_binding_visits`, `max_binding_rounds`; truncates: `max_paths_per_value`, `max_path_bytes`, `max_alias_hops`, `max_arrow_nesting`, `max_scope_nesting`, `max_static_steps`, `max_resolution_depth` |
| `resolution` | truncates: `max_resolve_steps`, `max_resolution_depth`, `max_equal_modules`, `max_alias_tries`, `max_alias_targets` |
| `classes`, `calls`, `reach` | truncates: `classes:max_method_order`, `classes:max_descendants`, `calls:max_name_targets`; coarser: `calls:max_class_origins`, `reach:max_components` |
| `arguments`, `returns`, `insertions` | coarser: `arguments:max_literal_visits`, `arguments:max_element_visits`, `arguments:max_position_edges_per_function`, `arguments:max_edges_per_param`, `returns:max_edges_per_call`, `insertions:max_placed`, `insertions:max_position` |
| `closures` | truncates: `max_forwarded_parameters`; coarser: `max_capture_ports`, `max_passed`, `max_nesting`, `max_forwarding_rounds`, `max_derived`, `max_relayed`, `max_factory_work`, `max_flows` |
| `checks` | coarser: `max_visits`, `max_depth`, `max_members`, `max_text_chars`, `max_text_visits`, `max_text_depth`, `max_word_entries`, `character-replacements` |
| `checked-types`, `option-values` | coarser: `checked-types:max_model_visits`, `checked-types:max_returned_visits`, `checked-types:max_checked_classes`, `option-values:max_option_visits` |
| `sinks` | truncates: `max_build_steps`, `max_building_calls`, `max_base_key_visits`; coarser: `max_shape_visits`, `max_concat_visits`, `max_own_key_visits`, `max_callee_landing_steps`, `max_target_visits`, `max_target_depth`, `max_length_visits`, `max_length_depth`, `max_constant_depth`, `max_text_nesting`, `max_text_parts`, `max_text_bytes`, `max_landing_depth`, `max_landing_steps`, `max_landing_total_steps`, `max_argument_vector_steps`, `max_host_choosers`, `max_stored_function_names` |
| `summaries`, `propagation` | stops: `summaries:max_summary_iterations`, `summaries:max_summary_visits`, `propagation:max_propagation_visits` |
| `witness`, `chop`, `candidates` | stops: `witness:max_witness_steps`, `witness:max_witness_total_steps`, `witness:max_shared_state_hops`, `witness:max_class_key_visits`, `chop:max_chop_nodes`, `candidates:max_candidates`; coarser: `witness:max_expansion_depth`, `witness:max_direct_way_steps` |
| `stored` | stops: `max_stored_visits`, `max_stored_writes`, `max_stored_reads`, `max_propagation_visits`, `max_class_key_visits`, `max_witness_steps`, `max_witness_total_steps`, `max_shared_state_hops`, `max_chop_nodes`, `max_candidates`; truncates: `max_origin_visits`, `max_definition_walk`, `max_definition_depth`, `max_name_steps`; coarser: `max_entry_depth` |
| `served-paths` | truncates: `max_path_steps`, `max_served_roots`, `max_alternatives`, `max_segments`, `max_path_depth`, `max_text_nesting`, `max_text_parts`, `max_text_bytes` |
| `constants` | truncates: `max_constant_depth` (a callback rule, a served path, a request-forgery pointer or the route inventory needed the constant), `max_text_parts`, `max_text_bytes` (the route inventory needed it) |
| `undecided-checks` | coarser: `max_tests`, `max_tests_around`, `max_origins`, `max_test_reading`, `max_check_depth`, `max_walk_depth`, `max_walk_steps`, `max_conditions`, `max_deciding_steps` (a finding whose question is cut stays as it is; `max_tests` also says that reading the tests of a file took longer than 5 s, a limit that cuts at another place on another machine) |
| `evidence`, `program-view` | truncates: `evidence:max_type_rule_visits`, `evidence:max_typing_steps` (rules left out of a finding's list of atoms), `program-view:max_origin_visits` |
| `request-forgery`, `named-modules`, `call-graph` | truncates: `request-forgery:max_pointers`, `named-modules:max_name_bytes`, `named-modules:max_segments`, `named-modules:max_equal_modules`, `named-modules:max_alias_tries`, `named-modules:max_alias_targets`, `call-graph:max_call_graph_edges` |

**Text of a string.** One string is taken apart into at most 4,096 parts and 64 KiB of literal
text (`max_text_parts`, `max_text_bytes`). Past that, a string built inside it stays one
interpolated value at its place, and a constant is not known to be one. The row says what that
means: `coarser:sinks` where a sink is judged; `served-paths` for a path, which may then not be seen
to lie under a served directory; `constants` for a constant the route inventory needs, whose route
is then listed without its path. Finding where taint lands in one sink value takes at most 65,536
steps; past them the taint counts as the whole value (`coarser:sinks:max_landing_steps`). All sink
values of one propagation share 20 million steps, so that thousands of sinks given one object with
thousands of uses end in time too; past them the taint counts as the whole value at every sink that
is left (`coarser:sinks:max_landing_total_steps`). A look for a constant, or for the calls that
built a value, goes through each branch merge once.

**Text the lowering copies.** The lowering copies the text of one constant into another string, up
to 64 KiB for one string and, for one module, 512 bytes for each byte of source read so far (32 for
each byte past the first 64 KiB). Past the bound the value stays one part of the string and is
followed as before (`coarser:lowering:string-parts`), a template used once more is one value whose
own text is not told apart (`lowering:template-parts`), and a membership test leaves the value it
tests as it was (`coarser:lowering:membership-test`).

The misuse rules and the lowering write their own rows: a `capped` row that names the rule or
the check, a partial range of the module, or a `config` row in state `ignored-capped`. A name,
string literal, member chain, wrapped expression, assignment target or regex pattern longer or
deeper than the misuse rules read of one puts its file in state `capped` at stage
`misuse syntax-reading`, with the limit in words.

**The registry.** `bounds.rs` lists every work bound of the flow, IR, misuse, JavaScript and Python
crates that has a name: each `const MAX_*`, each `WorkBounds` field and each integer
`FlowOptions` field, with the file that defines or reads it. Each is in exactly one list:
`REGISTERED` (with the row it writes), `EXEMPT` (with the reason nothing a scan reports can
depend on it) or `PENDING` (it still cuts without a row, with the change that will register it).
`PENDING` is empty in this version. `tests/bound_registry.rs` reads the source text and fails
on a bound in no list or in two, on an entry whose bound is gone, and on a row that nothing
writes or that is written twice. So a new bound of the flow analysis is

1. a constant named `MAX_*` beside the loop it bounds, never a bare number;
2. a `Bound` with its stage, name and effect, and one `hits.note(bound, unit)` where it cuts;
3. a `REGISTERED` entry, and a test with a twin just inside the bound that writes no row.

`cargo test -p hunterkai-flow --test bound_registry -- --nocapture` prints how many bounds each
list holds, and the pending ones.

## 6. Tiers

A flow candidate gets its tier from the first rule that applies:

1. **Plausible**, if any of these hold:
   - the witness passes through a database write and a later read (section 5, stored values):
     the store is modelled, not proved → `modelled-store`;
   - the class is held (XSS) → blocking cause `held-class`;
   - the source or the sink is heuristic → `heuristic-source` or `heuristic-sink`;
   - a `when` or `unless` condition of the sink could not be decided at that site, the value
     does harm only in a place of the argument the engine cannot tell it is in, or the
     source's values do harm only under a condition its atom names →
     `undecided-condition` (section 5, sink conditions, URL positions, argument vectors, doubled
     quotes and facts);
   - every way to the sink stands behind a check HunterKai sees and cannot work out →
     `undecided-condition` (section 5, undecided checks);
   - an atom on the path is a user atom that is not accepted → `unaccepted-atom`;
   - an atom on the path has a reserved origin (`drafted`, `proposed` or `witnessed`) →
     `unreviewed-atom` or `proposed-atom` (section 12; nothing produces these atoms yet);
   - the path has an `unknown` or `weak` edge → `unknown-callee` or `weak-edge`;
   - the witness passes through a value stored at run time into shared state (section 5,
     shared state) → `shared-state`;
   - the chop touches a partial or skipped region → `incomplete-region`;
   - a bound was hit → `capped`.
2. **Candidate**, offline and in agent mode: "candidate, not yet judged". Every edge is `strict`
   or `wide` (a wide edge shows as the finding's `edge_tier`), every atom is hand-written and
   built in, the witness passes through no shared state, the region is complete and the class
   is not held.
3. **Validated** only after the BYOK funnel's claim atoms are re-checked by the engine (model
   judging is experimental and opt-in). The offline engine never produces it, and a raise says
   only that a model's claims are consistent with the engine's evidence. An agent host's verified
   claims give **agent-observed** (`rpc.md`, section 3.7). The judge outcomes, the same for both
   routes:
   - every load-bearing atom (`flows`, `source_controlled`, `reaches_position`,
     `no_class_sanitizer`) verified, no other atom failed and, when the chop holds any check, a
     verified `unguarded` atom: Validated (BYOK) or agent-observed. `unguarded` verifies only on
     a chop without checks, so a finding whose chop holds a check the engine cannot rule out as
     a guard is never raised: the engine says so, naming the first located check.
     `no_class_sanitizer` fails for a sanitizer that the spec packs list for the finding's class.
     One for another class does not count, and neither does the dangerous call itself:
     `redirect()` reflects nothing as markup, and is the sink of an open redirect;
   - a decline, a load-bearing atom missing, an atom that did not verify, or a chop that holds
     checks: still a **Candidate**, listed by default, with blocking cause `judge-unconfirmed`,
     and labelled as a candidate a model judged: "not yet judged" is kept for candidates no
     model has judged, and a report section or count that holds both kinds says how many of each
     it holds;
   - no judgement (budget, provider error, refusal, invalid output, timeout, cancel): still a
     Candidate, with blocking cause `not-judged` (or `budget`);
   - a skeptic's `neutralizer_at` at a node of the finding's slice is **certified** only from the
     engine's own facts: a `guard` objection at a guard node whose check carries a recorded
     control fact and that the engine's check models accept for the class, or a `sanitizer`
     objection at a call whose result carries the value to the sink and that the models accept
     for the class. A certified objection makes the finding **Unresolved**, with blocking cause
     `judge-objection`, whatever the hunter said. Any other objection is a **dispute**: the
     finding keeps the hunter's outcome and stays listed, and the reports say a model disputed
     it, where, and why the engine could not certify the objection (`source-not-controlled` and
     `sink-not-dangerous` are always disputes). No analysis records the facts certification
     needs yet, since a check or sanitizer the models accept for a class already cuts the flow,
     so every objection is a dispute today. An objection off the chop is refused, recorded, and
     changes nothing. The BYOK skeptic pass is opt-in (`hunterkai scan --byok --skeptic`, or
     `byok.skeptic` true; `--no-skeptic` turns it off for one scan). An agent host objects through
     the MCP tool `object_to_finding`, as an agent skeptic, under the same certification.

   A judge therefore never hides a candidate: the default list loses a candidate only to an
   objection the engine certifies. The re-check proves that claims are consistent with the
   engine's evidence, not that a finding is real, so neither a raise nor an objection is a
   certificate. A run keeps the atoms of each judgement, and the outcome is derived again from them
   when the run is read, by the rules of the engine that reads it.
   A source a claim may cite is one the record lists as a hand-written source: an API source
   (role `source`), or the callback, decorator, class-method or file-export rule that made a
   handler parameter a source (role `param-source`, listed besides the rule's own role), so a flow
   from a typed handler parameter can be raised like any other.

`hunterkai-flow` decides each candidate's first blocking cause; `hunterkai-engine` keeps it and
re-derives the rules above from the candidate's own facts, so a result is never promoted past its
evidence.

Misuse rules give **misuse present**. A rule can also list contexts (`plausible` in
`rules/README.md`) that hold a finding at **Plausible**, outside the default list, and say why in
front of its message:

- `configured-setting`: the code reaches the misuse only when a setting of the application
  selects it, and the message names the setting. The conditions around the match are evaluated
  with every setting left alone and again for a production deployment, so a check that is off by
  default, or outside a development branch, stays misuse present. So does one that the file itself
  or another file of the scan switches on, with a constant, an insecure default or something a
  caller works out, and one that is off in the other branch too. A value in the same file is tied
  to the setting by names, and the message says so and where it stands. One in another file counts
  only when more than the name ties the two: the module or class that the setting is read from (or
  a settings module of the package that hands it on), the object through which a framework gives
  out the settings, an environment variable, or a call of that very function through an import,
  under whatever name. Otherwise the finding stays Plausible, and the message names the file and
  line of the value. Configuration files that are not code are not read for this.
  An address read from the configuration is a setting of this kind when the condition asks whether
  it begins as one of the computer itself (`settings.URL.startswith("https://localhost")`), and so
  is the mode of a connection that is compared with a word that gives the check up
  (`connection.sslmode === "no-verify"`). A field of a class that takes its values from the
  environment (`BaseSettings`) is one with the default that the class gives it; the name of a class
  says nothing, since a request may fill any other. A context that `ssl.create_default_context()`
  made is on until a mode of the connection that gives the check up relaxes it
  (`self.tls_mode == "encrypt"` in such a class, `os.environ.get("TLS_MODE", "full") == "encrypt"`),
  and only when the same file shows a default that is another mode: that an address is set, or that
  TLS is on, holds in every installation, and a default that does not show may be the relaxed mode.
  The files of the repository that give the application its environment (`.env`, `.env.example`,
  `docker-compose.yml`, the `ENV` of a `Dockerfile`, `[env]` in `fly.toml`) answer like a default
  in the code: one that turns the check off keeps the finding misuse present, whatever the variable
  is called when a mode is compared with the word it holds, also as a parameter of an address
  (`?sslmode=no-verify`), unless the address holds a reference as well
  (`postgres://web:${DB_PASSWORD}@db/shop?sslmode=no-verify`). So does code that sets the variable
  (`os.environ["TLS_MODE"] = "encrypt"`). Files for development or tests, those that Git ignores,
  and the environment that a cluster sets are not read for this.
  Only what somebody who runs the program chooses is a setting. What a request, a message or
  another machine says is none, and neither is an argument that every caller has to pass and whose
  name says nothing about the check. Functions, properties and getters of the file are read, not
  believed by their names. HunterKai tells these apart by the names and shapes of common
  frameworks, so data that arrives in a way it does not know can still pass for a setting.
  An option whose value is no literal (`verify=settings.VERIFY_TLS`) is read the same way: off by
  default is misuse present, with the setting that turns it on in the message; off when a setting
  says so, or only while nothing says that the code runs in production, is held; and a value the
  evaluation does not know is not reported;
- `assumed-safe-use`: the code points to a harmless use that HunterKai could not confirm, and the
  message says what is assumed: that a connection to `localhost`, written so in the options of the
  call that opens it, stays on the computer; that a connection without a certificate check only
  serves to look at the certificate, when the function around it sends nothing, takes nothing else
  from the connection, passes it to nobody and names no certificate to trust; that a token decoded
  without a signature check comes straight from the provider's token endpoint, or from the session
  where the application put it, or that a file which verifies tokens verifies this one too (for
  PyJWT only when the object that keeps the token verifies that same field). A function that only
  takes the token as a parameter is held as well
  when no call in the scan passes it something from a request, a header, a cookie or a message and
  no framework or package calls it: HunterKai then does not see where the token comes from, and the
  message says so. A caller in another file that itself only takes the token and may be called from
  a third one keeps the finding listed, since nobody asks about that one. What the file shows comes
  before any name: a function called `fetchToken` has to send a request for the token, and a session
  that the file fills with a value of a request is no such place. For a function of another file the
  name and what it is given are all there is to go by, and the message says "going by the names".
  Findings in settings for development are held with this cause too, and their message starts with
  "Settings for development". Debug mode, any host name, a published signing key and a fixed
  password are a weakness of the settings that serve others, so the rules for them share one
  decision about the file. What the file says about itself is only a sign: a class, a module or a
  project folder named for development, or a list of allowed hosts that holds nothing but the
  machine's own names. The other files have to confirm it: there are other settings to run with, or
  nothing in the scan starts a server with these, and no code uses them for whoever says nothing
  (the table is in `rules/README.md`). For the project that a package has for its tests
  (`testsite/settings.py`) the settings of a test runner have to name it too (`tox.ini`,
  `pytest.ini`, or the sections of one in `pyproject.toml` and `setup.cfg`), the package has to lie
  beside it, and no container, service, start script or task in `pyproject.toml` may run the command
  line of the project. A name alone holds nothing: a class or a module that is all the settings
  there are stays misuse present. The only settings of a project are held when they answer nothing
  but the machine's own names, or lie in the folder of a project for development, and nothing in the
  scan starts a server with them. A server that somebody starts with them from outside the
  repository is not seen, nor one that a `Dockerfile`, a Compose file or a script starts through the
  command line of the project (`python manage.py runserver`): the message says what was not found, and
  no more. A secret is held only under a name that says that the project made it up itself, such as
  the password of a database, and not beside the address of another machine; a credential under any
  other name stays misuse present. The other files are read as text, and past a work bound no finding
  is held for this reason, with the `capped` row `settings-for-development:comparisons`.
  A literal key that the module itself compares when it is loaded, and with which it ends the
  program, is held as well, when it is the default of that one setting and no other file reads it.
  The check has to run with every setting left alone: one that asks whether the stage is production
  lets whoever forgets the setting start with the published key.
- **`assumed-safe-use`, "Data for development".** A program that fills a database makes up tokens
  and digests for its own records. One that sets up a production system looks the same, so its name
  says nothing. What the rules for production code find in one is held only where the project
  declares the program (`prisma.seed` in `package.json`, `migrations.seed` in `prisma.config.*`),
  the tests use it, production code does not, and no script, container, workflow, document or
  module of the scan runs it for anything but development and tests, a script for development that
  starts the application included (`rules/README.md`, "Programs that fill a database"). A hard-coded
  secret there is never held for this reason, since it may be the password of the first
  administrator. What this cannot see: somebody who fills a production database with the program by
  hand, without a word about it in the repository. The message says so.
- **`assumed-safe-use`, a checkout that the action refuses.** Since June 2026 `actions/checkout`
  itself refuses the code of a pull request from a fork in workflows that run with the base
  repository's privileges, unless the step opts in. A step whose version is known to refuse, from its
  tag or from the comment behind a commit id, is held. HunterKai believes that comment: it does not
  look the commit up, since a scan makes no network call. What the action lets through stays listed.
  So does a refused step when something of the workflow can run after the refusal, because a script
  can still fetch the code there: with `continue-on-error` on the step, and with an `if:` of any step
  or job that holds `always()`, `failure()` or `cancelled()`. HunterKai does not ask what runs then
  (`rules/README.md`, "refusal"). In this version the whole rule is held for review (below), so what
  is not held for this reason is Plausible as well, with the cause `held-rule`. Not known is whether
  the action still refuses under `workflow_run` when the fork was deleted before that run started. The
  message says so.
- **`assumed-safe-use`, a cookie that holds a flag.** The rules for cookies without Secure or HttpOnly
  go by the name of the cookie (`auth`, `session`). When the value that the call sets is a constant
  that says yes or no, or names a state (`True`, `"1"`, `"logged_in"`), nobody who reads the cookie
  learns a credential, so the finding is held. A constant that is a key or a password, any word that
  could be one, and every value that is no constant leave the finding as it is. So does a cookie that
  the call signs (`signed: true`, a `secret`) or may sign through arguments that it does not show:
  whoever copies the signed value is let in with it. A cookie with the word `state` or `nonce` in its
  name stays as well, because these two values of a login at another service must not be constants
  (RFC 6749, section 10.12; OpenID Connect Core, section 3.1.2.1).

A context never drops a finding, and a work bound in it keeps the finding misuse present and
writes a `capped` row. Authorization classes give **Assist** pointers, and so do
other review pointers, such as a cookie-authenticated route with no CSRF control in its
application (section 5): a `fact` claim, never a vulnerability. "Confirmed"
never renders in this version.

A finding in a file of a language in the `preview` band is capped at Plausible too, with the
blocking cause `preview-language` (section 12; no language is analysed as a preview yet).

A route that violates an accepted route policy gives a finding at **Plausible** with the blocking
cause `policy-pilot` ("a policy violation; route checks are read from the code's shape and can be
wrong"; section 11). No judge's claim atoms can raise it: they apply to flow findings only.

**Rules held for review.** Some rules are held, because in our own trials AI assistants called more of
their findings false alarms than real ones. A held rule is marked `held_for_review: true` where it is
declared: a misuse rule in its own entry (`rules/README.md`), a flow rule in a row of its spec pack:

```yaml
flow_rules:
  - {id: py.open-redirect, held_for_review: true}
  - {id: py.sql-injection, held_for_review: through-functions}
```

The mark has three values: `false` (the default) holds nothing, `true` holds every finding of the
rule, and `through-functions` holds the findings of a flow rule that are not direct.

- A finding is **direct** when at least one of the ways its data takes from the source to the
  dangerous call hands it to no other function of the project: no step of that way is a parameter
  (`param`) of a called function, a method, a constructor, a callback or a decorated function. What a
  helper only returns, and what a closure captures where it is made, is not handed over. A value that a
  method stores in a field and another method reads there is not handed over either, unless it
  came in as a parameter before, and a class that writes no constructor of its own (a dataclass)
  takes nothing in as one.
- The evidence shows one way, the shortest, and the search keeps no other, so the evidence alone does
  not decide. When it shows a parameter, the engine walks from every place the root cause enters the
  program, over the edges that hand nothing over, and looks for a value the search of the sink starts at
  (`hunterkai-flow::direct_ways`). It keeps to the edges a candidate may rest on: no weak or unresolved
  call, nothing stored into state kept across calls. A finding the walk shows to be direct is listed,
  with the way its evidence shows, which can be a shorter one through a function. The walks of one
  scan have a bound (`max_direct_way_steps`); past it the findings that are left count as not direct,
  so they are held, and the ledger gets a `capped` row. Without a rule that is held this way there is
  no walk.
- A misuse rule reports one place and follows no data, so it is held as a whole or not at all. Its
  rule file does not load with `through-functions`.
- A flow rule is one class in one language family, `<family>.<class>`: its row stands for every
  sink of the class in the packs of that family, whichever pack of the family holds it. The packs
  do not load when a row names no such rule, or when two rows name one. A rule without a mark is
  not held.
- A finding its rule holds is at most **Plausible**, with the blocking cause `held-rule`. The mark
  only lowers: a finding something else already keeps at Plausible or below keeps its tier and its
  cause. No judge and no agent host raises it, since they raise candidates only.
- Every format treats it like any other Plausible finding. The terminal and Markdown name the held
  rules and their exact counts in one line, with the option that lists the findings
  (`--show plausible`), and the scan summary carries the same sentence in its `notices` for every
  client to show beside the counts. There it names the whole command and SARIF's own option
  (`--sarif-include plausible`), because a client shows it whatever the format of its report and
  may take no such option itself. A second sentence names the rules among them that are held for
  findings that pass through several functions, and a listed finding of such a rule gives that as its
  reason (`hk.tier_reason` in SARIF). In a diff scan both count the selected findings only. When the
  report goes to a file, or is JSON or SARIF, the command prints the `notices` on standard error, so
  that counts without a list never read as nothing found.
- The CLI also gives these findings to a coding agent without being asked, in a part of their own called
  "Less sure": in the answer of `hunterkai check`, in a hand-over from the command or the app, and in the
  MCP prompt `fix_findings`. The part says that most of them are likely to be false alarms and that
  nothing is to be changed without a real problem. When an agent leaves one of that part as it is, a
  comparison does not count it as left; one that a person chose, with `--ids` or in the app, counts like
  any other. The lists, counts and files of a person do not change.
- The coverage ledger's row of a class names the held rules of the class, whether or not the scan
  found anything with them, and apart from the others those held for findings that pass through several
  functions. A class with every rule held for all its findings has the state `held`.
- The mark is no part of an occurrence id or a cone signature, so dismissals and baselines hold
  when it is set or removed. It is part of the pipeline key, like the rest of the rules' data.

## 7. Engine CLI and JSON-RPC

- `hunterkai-engine scan <path> [--format text|json|sarif|md] [--output <file>] [--audit|--trusted]`
  runs a whole offline scan, untrusted unless `--trusted` is given. This is the CI tool.
  `--diff <base>` or `--changed-files <file>` (with an optional `--base-results <file>`) makes it
  a diff scan (section 10), and `--fail-on <tiers>` sets exit status 1 when an open finding of
  those tiers is reported (in a diff scan, a new one; by default there, candidates and stronger).
  `--git <absolute path>` (with `--diff` only) names the Git program to read the base with, as the
  RPC's `diff.git` does; the file universe's listing runs the same program.
- `--policy <file>` names a route policy kept outside the scanned tree (section 11).
- `hunterkai-engine version` (or `--version`) prints the engine version.
- `hunterkai-engine serve` speaks JSON-RPC 2.0 over stdio, one message per line. Methods:
  - `initialize`;
  - `scan` (returns a `scan_id` and a summary);
  - `findings`;
  - `explain`;
  - `coverage`;
  - `slice` (redacted);
  - `submit_claims` (claim atoms read strictly, then re-checked);
  - `report`;
  - `expand`, `callers`, `guards` and `list_validated` (graph queries over a finished scan, for
    the user's agent host; no query claims that a check dominates a node, because this version
    records no control flow);
  - `dismiss`, `remove_dismissal`, `list_dismissals`, `write_baseline` and `read_baseline` (the
    review records, section 9);
  - `bundle` and `verify` (verify bundles, section 9);
  - `inventory`, `policy_draft` and `policy_check` (the route inventory of a finished scan, a
    draft policy built from it, and a route policy as a scan would find it; section 11);
  - `shutdown`.

  Progress arrives as `progress` notifications. [`rpc.md`](rpc.md) is the precise contract:
  framing, params and results, errors, and the one-shot form.
- The npm CLI launches the engine by absolute path after checking its hash, with a minimal
  environment that holds no provider key.

## 8. Tests

- **Golden IR tests** per lowering construct (`hunterkai_ir::display::dump`).
- **Fixture twins** under `tests/fixtures/<family>/<class>/`: a vulnerable file and a fixed twin. The vulnerable file must fire and the twin must not. The CSRF cases of each family are also scanned as one directory, where every vulnerable case keeps its pointer.
- **Spec-row snippets** (`must_flow`, `must_not_flow`) run against the full pipeline, using the test-only pack (`hunterkai_test.source()`, `hunterkai_test.sink(x)`) where a neutral source or sink is needed.
- **Conformance** (`hunterkai-conformance`): every spec-row snippet and every fixture case run through the libraries (universe, parse, lower, flow, misuse), scored per class and language, and compared with committed baselines that can only get better. A fixture case's flow analysis gets the test scope a scan would give it (section 1). The reports land in `target/tmp/conformance/`; `HUNTERKAI_RECORD_BASELINE=1 cargo test -p hunterkai-conformance` records an improvement.
- **Hostile-input tests:** deep nesting, huge files, invalid UTF-8, symlinks out of the tree, crashing input, and escape sequences and bidi characters in paths.
- **Determinism:** the same input twice gives byte-identical records.
- **Route inventory fixtures** (`tests/fixtures/routes/`): per framework, an application with
  protected and unprotected routes, a checked and an unchecked object read, and an accepted
  policy it violates, with a fixed twin that must not violate it; and an application of a
  framework defined only in the test's own spec pack.
- **Real repositories** are scanned read-only, outside the repository, to find gaps. Fixes are generic, with a synthetic fixture (AGENTS.md rule 1).
- **CI** (`.github/workflows/ci.yml`). Every push to `main` and every pull request runs the
  repository rules, formatting, clippy, `cargo test --workspace` (unit tests, golden files, the
  fixture corpus and the pack snippets of `hunterkai-conformance`), the npm package's checks, the
  licences and known vulnerabilities of the dependencies, and a **determinism job** that scans the
  fixture corpus at 1 and at 4 analysis workers and compares the bytes of the findings and the
  coverage ledger. The npm package's tests that start a real engine run in the job that tests the
  engine, with the engine it built; where `HUNTERKAI_TEST_ENGINE` names none, they are skipped. The
  engine and the npm package are tested on Linux, macOS and Windows. In a private copy of the
  repository only a run started by hand (`workflow_dispatch`) does that, and pushes and pull
  requests are tested on Linux. Cargo's build output is cached. No property-test framework is in use.
- **Embedded data.** `hunterkai-specs` and `hunterkai-misuse` embed their packs and rule files
  with paths relative to the crate's manifest directory, never absolute paths, so a moved or
  shared target directory cannot embed another checkout's files; their `embedded_*` tests check
  the generated tables against the files of the checkout.

## 9. Review records and verify bundles

### Review records

A person's decisions about findings live in the repository, so a team shares them through
version control: one file per dismissal (`.hunterkai/dismissals/<occurrence id>.json`, so
dismissals made on two branches merge without a conflict) and one baseline
(`.hunterkai/baseline.json`). The engine is their only writer (`hunterkai-engine::review`):

- **Dismiss.** For one finding of a completed scan of the root: the occurrence id, the cone
  signature, the guards and sanitizers the person saw, the reason, who and when, the engine
  version and how the person confirmed it. A dismissal is a person's decision: the client states
  the confirmation (`terminal` or `ci-yes`), the CLI refuses a command an agent host runs, asks
  on a terminal and refuses without one unless `--yes` is given on a CI run, and the MCP server
  offers no tool for it. Each dismissal
  and removal is also appended to the repository's hash-chained disposition log in the state
  directory.
- **Baseline.** Every open or already baselined finding of a scan, by occurrence id with its rule
  id and cone signature: no code, no path, no secret. An entry that is already there with the
  same cone signature keeps when and by whom it was added. Findings a person dismissed
  (`dismissed`) and findings the engine refuted with a certificate (`refuted`) are left out and
  counted under those two names. A trusted scan marks accepted findings
  `baselined`, so CI can fail on new findings only.
- **Lapsing.** A record holds only while the finding's cone signature is unchanged: the code its
  data passes through, the other places the data comes from, the checks in front of the route
  handlers these lie in, and the number of findings that only their order tells apart from it.
  Section 12 has a table of the changes a record outlives and of those that end it. When the
  signature changed, the finding is open again, its explanation says why, the ledger has a
  `lapsed-cone-changed` row (`<path>` of the dismissal file, or
  `.hunterkai/baseline.json:<occurrence id>`), the scan summary counts it, and the listings show the
  record as `lapsed`.
- **Scope.** A record keeps the scope of the finding it was written for (`scope: "test"`,
  absent for production). A record written while its finding was in test scope holds only while
  the finding stays there: its author reviewed test code, not code the application runs, so
  once production code runs the finding (it imports the test helper, say) the record lapses as
  above, with a `lapsed-scope-changed` row. A record of a production finding covers it in either
  scope. The scan decides every finding's scope before it applies the records.
- **Trust.** Scans honour the records only in trusted mode (section 1, and `rpc.md` 3.2); an
  untrusted scan lists each as a ledger row and applies none.
- **Safety.** References are display or occurrence ids, checked before any file is touched;
  reasons and names are bounded and plain; writes are atomic, never follow a symbolic link, and
  run under the repository's ledger lock.

### Verify bundles

Every scan writes `verify.json` (`hunterkai-engine::verify`): the tree it saw (the commit, read
from `.git` files without running Git; a hash of the whole universe; each analysed file's content
hash), the engine version and pipeline key (spec packs, misuse rules, test-scope rule,
occurrence-id scheme), the scan
configuration that can change results, every candidate as the scan recorded it, and every judge's
claim atoms with the engine's results and the tier it recorded. `submit_claims` rewrites it.

`verify` re-derives a bundle cold: it scans the checkout with the bundle's configuration, compares
the pipeline and the tree (file by file), compares every candidate by occurrence id, and re-checks
every claim atom against the new scan's evidence (node ids move to the same place of the new
slice) before deriving each tier again. It never takes a stored verdict as an input, lists every
difference, and passes only when there is none. The bundle's digest catches an edited file; it is
not a signature, because anyone can work it out again. But a bundle whose findings or claim results
differ from what the checkout gives does not pass. What `verify` cannot show is which judge submitted
the claims. A bundle is data, so it
never decides trust: a trusted scan's bundle re-derives trusted only when the caller trusts the
checkout (the CLI asks its trust store, as for a scan), and otherwise untrusted, with the
difference listed. `rpc.md` (Verify bundles) documents the format.

## 10. Diff scans

A diff scan reports what a change touches, so CI can fail on new problems only. It analyses the
**whole post-change tree**, exactly as a full scan does, because flows cross files: a change in
one file can make a finding whose source or sink lies in another. Only the choice of what the
reports list differs.

### Change sets

`hunterkai_universe::changes` reads the change set; `hunterkai-engine`'s `diff` module selects
the findings.

- **A Git base revision** (`--diff origin/main`). The change set is taken against the merge base
  of that revision and `HEAD`, so commits on the base branch that the change lacks are not its
  changes. The tree on disk (committed or not, tracked or not) is compared with the merge base's
  tree file by file, by HunterKai: a file is unchanged when its bytes have the blob id of the
  base's file at the same path (also with CRLF line ends read as LF). Otherwise the base's blob is
  read and the two texts are compared line by line, with the lines the analysis reads (Myers'
  algorithm, bounded by an edit distance and a work budget). Added and modified lines are changed;
  where lines were only deleted, the lines on either side of the deletion are, so a removed check
  marks the code around it, and the place is kept for the selection below. A file the base does not
  have at that path (added, moved, renamed, untracked) is changed in whole.
- **A changed-file list** (`--changed-files <file>`), as CI systems provide one: one path per
  line, relative to the scanned directory. Each listed file is changed in whole. A line may hold a
  name in quotes as Git writes it, and the list may begin with a UTF-8 or UTF-16 byte-order mark.
  Entries that name no file of the scan, or that are not relative paths inside it, are counted, and
  the reports name the first of them.

Only files a later stage analyses are compared. The changed source files the scan left out (a
minified bundle, a file in a vendored folder, a file an ignore rule hides, a symbolic link with the
name of a source file) are collected with the reason: those the list names, or, for a Git base, those
whose entry in the commit of `HEAD` is not the merge base's. A minified script among them counts as
changed in whole, because its text is searched for keys of known formats: a key in it is listed, and
fails the gate like any other. With a Git base that needs a commit: a minified script that is not
committed yet is no change. A file without an extension is one of them when the `#!` line it starts
with on disk names a language HunterKai analyses; only a regular file inside the tree is read for
that, through no link. Every bound (the list size, Git's tree listing, the size of base blobs and of
all compared bytes, the line diff's budget) over-reports; none hides a change.

### Git safety

The scanned repository is untrusted, and Git reads configuration from it, some of which names
programs Git would run. HunterKai never lets one start:

- **Object reads only:** `rev-parse`, `merge-base`, `ls-tree` and `cat-file --batch`. None of them
  reads the working tree or the index, so clean and smudge filters, textconv, diff drivers,
  external diffs and the fsmonitor are never involved, and no hook runs. HunterKai compares the
  working tree itself.
- **A scrubbed environment:** an empty environment plus a fixed set of variables. `PATH` is Git's
  own directory, there is no `HOME`, `GIT_CONFIG_NOSYSTEM` is set and `GIT_CONFIG_GLOBAL` is the
  null device, prompts, lazy fetches and replacement objects are off, and no `GIT_*` variable of
  the caller reaches Git. No pager runs (Git's output is a pipe).
- **Command-line configuration**, which wins over the repository's, turns off the fsmonitor,
  hooks, credential helpers, the askpass program, every transport protocol, automatic
  maintenance, submodule recursion and the multi-pack index, which can name packs outside the
  repository. Git is never asked to fetch.
- **A fixed argument list.** The only user text is the base revision, checked first: 1 to 256
  characters, not starting with `-`, no whitespace or control characters. Every other argument is
  an object id Git printed.
- **Bounds:** one deadline for all Git commands and an output cap on each.
- **Git is found by absolute path** (the one the CLI passes, or the first `git` in an absolute
  directory of the engine's search path). It must be a file outside the repository around the scanned
  tree (the nearest folder at or above it that holds `.git`), outside every `node_modules` folder and
  outside the program folder of a Python virtual environment. The folder of a Yarn 2 or later run is
  known only from the caller's environment, so the command line leaves it out, not the engine.

Git also reads the files a repository names, wherever they lie, and on Windows such a name can lead
to another machine. So an untrusted scan looks at the `.git` directory before Git runs
(`hunterkai_universe::repository`), and does not start Git in the repository when one of these
holds:

- `.git` is a file or a link, as in a linked worktree or a submodule, or no complete repository;
- it shares the directory of another repository (`commondir`) or borrows objects
  (`objects/info/alternates`);
- its configuration, read by Git's own grammar, holds an include, `core.worktree`, another place
  for the refs or an extension HunterKai does not know, or cannot be read;
- a symbolic link stands anywhere in it but in `hooks`, or its list of ref tables names one
  elsewhere.

Git then runs at the top of the checked repository, so that it finds no other one. In a partial
clone it must know `--no-lazy-fetch`, since an older Git could fetch. A trusted scan does not
check, so these repositories can be compared there.

A missing Git, a directory outside any work tree, an untrusted repository that leads elsewhere, a
revision that is not in the local history, no common history, a repository Git refuses (an unsafe
owner, say), a timeout or a reached bound makes the base **unavailable**.

The canary tests (`crates/hunterkai-universe/tests/changes.rs`)
build a repository whose `.git/config`, `.gitattributes` and hooks name a program for every
hook, the fsmonitor, a diff driver, textconv, clean, smudge and process filters, an external
diff, a credential helper, a pager, the askpass and SSH programs, aliases, and a promisor remote
whose lazy fetch would start a transport, and prove that none of them runs (while an ordinary Git
command in the same repository does run them). Further tests give Git a program that cannot start,
and show for each of the shapes above that nobody tries to start it.

The selection is only as reliable as the history: whoever controls a `.git` directory can make a
change look old. Use diff scans on checkouts that CI made itself, and a full scan for code whose
repository you did not create.

### Selection

A finding is selected when:

- **its evidence touches the change set:** its record's location, its source, any step of the
  whole witness (not only the steps the record lists), the flow candidate's source and sink, another
  place whose data reaches the sink (`other_sources`), or a located check on its chop lies on a
  changed line or in a file changed in whole; or
- **the change is about what lies between its steps:** in a function that the witness steps through, or
  in a callback written inside it, a call of another such function lies on a changed line, or lines were
  only deleted between two steps, or between a step and such a call. A call is no step of the witness,
  and what stood on the deleted lines may have protected the data; or
- **the change connected another place with it** by the same rule: in the function around the place, a
  call of a function that the witness steps through lies on a changed line, or lines were only deleted
  between the place and such a call or a step of the witness. The line of the place itself can be as it
  was; or
- **it is new since the base results:** `--base-results` names the JSON report of a scan of the
  base, the report lists every finding of the base, and it does not hold the finding's occurrence
  id. A finding they list in test scope that is in production scope now counts as new: the
  application did not run it in the base; or
- **more is wrong with it than the base results say:** they hold it, but its data also enters at a
  place that they do not list for it, or they hold it only as Plausible and nothing in its evidence
  keeps it there any more.

What stands in a callback among the arguments of such a call is no part of the call when the call graph
has the callback, because a function of the project or a library that a rule knows calls it. An edit in
any other callback written there lists the finding too.

A finding the base results hold as it is now is listed when it touches the change, but it is not
new.

**A new way into an old finding.** A pull request that adds a second page which passes its request
data to an old, accepted query adds no finding: the query is the same one. So a diff scan compares
the places the data comes from, the source and `other_sources`, and names each new one. A place is
one of the base's when its file, its function and its code are the same, whatever its line; when only
the file or only the name of the function is another and the base's function is gone from its file,
because it was moved or renamed; and when only the code is, if the function has a name of its own, so
that editing how a page reads its request makes no old finding new. A handler without a name is known
by its code alone: with other code, where the change touches it or its call, it is a new place. Two
such handlers of one file that read the request with the same code are not told apart, so one can take
the place of the other. Without base results the places are named that lie on changed lines, or that
the change connected by the rule above.

Without base results, a change further away on the way from another place is not seen: a helper that
stops cleaning what a page hands it, a call between two functions that the witness does not step
through, or a line between the place and the call that is replaced by another one. With or without
them, one way is kept for each place, so a second way from the same place into the same statement is
not seen.

A finding keeps at most 8 places besides its source, which is where the search stops looking for them
(section 5). So a place that opens a ninth way into the same flaw, or a later one, can be missed; the
finding is still listed when a line of its other evidence changed. When the base results list 8, a
place they do not list may have been there before, and counts as new only when it lies on a changed
line or the change connected it.

Base results that do not list every finding (a capped listing, or the report of a diff scan) are
**incomplete**: a finding they hold existed before, but no finding is called new from them. Base
results that cannot be read are **unreadable**. Both are said in every report. Base results whose
occurrence ids follow another scheme than this engine's (section 12), or that name none, are
incomplete too, since none of their ids can match; scan the base again with this engine.

A finding caused by a change but whose evidence lies wholly outside it is selected only through base
results; give them when CI keeps them. A check deleted in a helper that the witness does not step
through is one example. A protection that other code replaces, some lines away from every step, is
another. A setting in another file that makes an old finding stronger is a third.

A check in front of a route, such as a decorator or middleware, does not make the finding behind it
another one. A change that takes the check away is listed only when it touches the finding too, and
with base results the finding is not new. Its review records lapse (section 12), and a route policy
(section 11) reports the route itself.

When the change set **cannot be read**, every finding is selected and counts as new, and every
output says why. A diff scan never claims that nothing changed, or that nothing is new, without
having read the base.

### Outputs

- The selection is part of the run (`ScanMeta.diff`, a `DiffScope`), so every report of the run,
  rendered now or later, lists the selected findings only and says what the scan was compared
  with and how many findings of the tree it leaves out. Text and Markdown add a line per finding
  saying why it was selected. JSON carries the scope under `diff`. SARIF carries the selected
  results only, a run property `hk.diff` (diff scan, source, base, merge base, state, counts and a
  statement), an `hk.diff` property on each result, and, with complete base results,
  `baselineState`: `new`, `unchanged`, or `updated` for a finding of the base that counts as new
  because more is wrong with it. An unreadable change set is a warning notification
  (`hk.diff.base-unavailable`).
- Text, Markdown and JSON name the new places of a finding (`new_places` of its selection), and SARIF
  lists them as `path:line` in the result's `hk.diff` property. Candidates that start at one place are
  otherwise shown as one entry; one with new places has an entry of its own.
- Every report names the changed source files the scan left out, with the reason: a folder skipped
  as a whole by its name and how many it holds, the ignored ones first, at most 100 in the scope
  (`DiffScope.skipped_changes`) and 10 in a sentence, the rest counted. In SARIF they are a
  notification (`hk.diff.skipped-changes`), a warning when an ignore rule hides any.
- Text and Markdown name the changed workflow files that were not checked completely
  (`DiffScope.unread_workflows`): a change to a workflow alone holds no source file, so the
  sentence about source files does not cover it. JSON has them under `diff`, SARIF in the
  notification each such file has in any scan.
- The `scan` summary carries `diff` (`rpc.md`, section 3.2), and `findings` takes a `scope` of
  `all`, `selected` or `new` (section 3.3).
- The coverage ledger gains a `diff` layer row (`ran`, or `unavailable` with no change set) and,
  when base results were given, a `diff-base-results` row (`ran`, `capped` when incomplete, or
  `unavailable`).

### The CI gate

`hunterkai_report::gate` decides which findings fail a run. A finding fails it when its tier is
one of the `--fail-on` tiers, it is **open** (baselined, dismissed and refuted findings never
count), and, in a diff scan, it was selected and counts as new: the base results do not hold it, or
more is wrong with it than they say (see Selection). A diff scan that names no tiers fails on candidates and every stronger tier (`validated`, `validated-policy`,
`misuse-present`, `candidate`); a full scan that names none fails on nothing. The exit status is
1 when a finding fails the run, and 3 when none does but a stage of the scan failed (section 1).

A diff scan with any tier to fail on also ends with status 1, and names the files, when an ignore
rule of the repository hides a changed source file from it: whoever writes a change can write such
a rule too. The index prevents that for every file it lists, and an untrusted scan without an index
analyses ignored source files, so it takes a trusted scan without an index, a file of `HEAD` that
the index does not list, or a changed-file list that names an ignored file. Minified bundles,
vendored folders and symbolic links change in ordinary work: the reports name them, and they fail
nothing.

### Cost

The change set is read on its own thread while the analysis workers run, and selecting findings
is one pass over them, so a diff scan takes about as long as a full scan of the same tree.
`timings.json` records `change_set_ms` (reading the change set, in parallel with the analysis)
and `diff_ms` (waiting for it after the analysis, and selecting).

## 11. Route inventory and route policy

The route inventory lists the routes of a project, the checks found on each route's way to its
handler, and the objects each handler reads by a key. It is the base of authorization checks: a
route policy the project's people accept turns the inventory into findings, and without one the
inventory points a reviewer at the routes that deviate from their siblings. Both live in
`hunterkai-engine` (`inventory`), on the read-only view of the bound program the flow analysis
lends (`hunterkai_flow::analyze_with`).

### What the spec packs say

Every framework fact is spec-pack data (`hunterkai_specs::routes`); the engine knows only the
shapes the rows describe:

| List | Says | Example rows |
|---|---|---|
| `routes` | How a route is registered: a registration call, a decorator, a file convention or a directive, with where the URL path, the methods and the handler are | `app.get(path, ...handlers)`, `@app.route(path, methods=...)`, `app/**/route.ts` exporting `GET`, `"use server"` |
| `route_mounts` | How routers are mounted under a prefix, and middleware registered on a router or application | `app.use("/api", router)`, `include("shop.urls")`, `register_blueprint(bp, url_prefix=...)`, `before_request` |
| `route_owners` | Constructors with their own prefix or dependencies | `APIRouter(prefix=..., dependencies=[...])`, `Blueprint(url_prefix=...)` |
| `checks` | Authentication, role and ownership checks: decorators, adapters, middleware, dependencies and their markers, guard calls and reads, base classes, listed permission classes | `login_required`, `method_decorator(...)`, `passport.authenticate()`, `Depends(...)`, `LoginRequiredMixin`, `permission_classes` |
| `principals` | Values that hold the current user | `request.user`, `current_user`, `req.user` |
| `object_reads` | Calls that read a stored object by a key or a filter, and where the model is named | `Model.objects.get(pk=...)`, `session.get(Model, key)`, `Model.findById(id)`, `prisma.model.findUnique({ where })` |

The stored values of section 5 read the `object_reads` rows as reads of their model too, so the
two analyses share one copy of what reads a model's objects.

The shipped rows cover Django and Django REST framework, Flask with Flask-Login, FastAPI with
Starlette, Express with Passport, and Next.js route handlers, API routes and Server Actions
(which Next.js exposes as POST endpoints, whatever page uses them), each written from the
library's own documentation. A framework defined only in a test's spec pack fills the inventory
the same way.

### The inventory

- **Routes.** One route per method, full path and handler. A registration's owner (the router,
  blueprint, application, URL configuration or directory it registers on) is named by where its
  value comes from; mount prefixes are joined from the top, an owner's own prefix included (a
  mount row may say that its prefix replaces the owner's). A class handler answers with the
  methods its rule lists (`get`, `retrieve`, ...); a class whose methods all come from a library
  is one route answering what the rule's default says. Routes of one owner are siblings.
- **Checks.** The middleware registered before a route on its owner and on every mount above it
  (in registration order, under a covering prefix; request hooks before every route), the
  dependencies of the route, its owner and its mounts, the decorators of the handler and its
  class, the class's base classes and listed check classes, the dependencies its parameters
  declare, and the guard calls, guard reads and tests of the current user in the handler and the
  functions it calls (two levels). A function of the project used as middleware, decorator or
  dependency is classified by the checks its own body (and its nested functions and callees)
  makes, or by the accepted policy's `checks`; otherwise it is an `unclassified` check, listed by
  name. A dependency made by a call (`Depends(crew_only("night"))`) is named after the
  function called and classified by the functions the call returns, and one that is an object of
  a project class by the class's `__call__`. Every dependency in the list that a route, a router,
  an application or a mount is given is listed, one that is not code of the project under the name
  the code gives it. What calls add to the list before (`guards.append(...)`) is in it, also when
  they do so on a condition, and a dict literal passed as keywords (`**options`) gives its
  entries. Not read are what the code adds to a router it has made
  (`router.dependencies.append(...)`), what a function adds to a list it takes as a parameter,
  and keywords from any other mapping. A dependency that a parameter declares supplies a value (a
  database session, paging), so it is listed only when it is a known check. The reports say that
  a route may have a check they do not show. A role check also counts as authentication.
- **Object reads.** Each `object_reads` call in the handler or a function it calls, with the
  model, whether the key comes from the request (the taint analysis's sources, or the handler
  parameters the route rule lists as request data, through conversions, fields, branches and
  arguments) and whether the read is `filtered` by the current user, `checked` against it
  afterwards (a comparison, a call that receives both, an object-level check), or `unchecked`.
  The result of a call to a sign-in check of the project holds the current user.
- **Assist pointers.** In a group of at least three sibling routes, a route that lacks a check
  more than half of its siblings (and at least two) carry; and a route that reads a model by a
  request key without an ownership check, compared with the other routes that read that model.
  Pointers are ranked by the share of siblings that carry what the route lacks, compared as exact
  fractions, and carry the counts (`siblings`, `siblings_with`) their rank rests on. They are
  never findings and never print a percentage.
- **Unresolved registrations.** A registration whose handler is not code of the scan, whose path
  is not a constant, or whose mounted value is not a router of the scan is listed, and is a
  coverage-ledger `routes` row (`unresolved-handler`, `unresolved-path`, `unresolved-mount`,
  `capped`); a route with a path that is not a constant is still listed, without a path.
- **Frameworks without a model.** `unmodelled_frameworks` names the web frameworks in use whose
  routes are not read (section 3); the inventory is then not complete.
- **Test code.** Registrations and mounts in test, fixture, example and build-tool code (the
  paths the misuse rules treat as non-production) are left out and counted
  (`test_code_registrations`, a skipped `route-inventory:test-code` layer row): tests often build
  an application of their own and mount the project's routers on it.
- **Bounds.** Routes listed (20,000; the rest are counted in `routes_omitted`), mount levels
  (8), paths per registration (8), checks per route (256, and one of each kind past them), call
  levels below a handler (2), functions per route (32), values per walk (256) and the whole
  inventory's work (20,000,000). A bound reached is a `route-inventory:<bound>` capped layer row,
  and the `route-inventory` layer row says `capped`.
  The walk up the mounts finds each router's chains once, so routers mounted many times at many
  levels, or in a cycle, cost what their mounts cost.

The run keeps the inventory as `inventory.json`, written like every run state file, and
deterministic. Route ids (`rt1-` and 16 hexadecimal characters) hash the rule, method, path,
handler and registration file and function, never a line number.

### The route policy

A policy is a YAML file: `version: 1`, an optional `draft: true`, an optional `default`
requirement, `routes` rules (matchers `path`, `methods`, `handler`, `action`, `framework`, and
`require: authentication | role | public`; the first matching rule decides), `objects` rules
(`model`, `require: ownership`, and `except` path patterns of routes that may read any object of
the model) and `checks` (project functions that are checks, with their `kind`; any other check of
unknown purpose is named the way the inventory lists it). In a path pattern, `*` matches within
one segment and `**` any number of whole segments; everything else, the framework's own parameter
syntax included, matches itself. An unknown field or a malformed pattern makes the whole policy
invalid.

- **Where it is read.** `.hunterkai/policy.yaml` only in a trusted scan; an untrusted scan lists
  it as `ignored-untrusted` and reads nothing of it. A policy kept outside the tree (the scan
  configuration's `policy_file`, the one-shot form's `--policy`) is read in untrusted scans too,
  since the tree cannot write it; while one is configured, the in-tree policy is
  `ignored-overridden`. A configured file inside the tree follows the in-tree rules.
- **Acceptance.** `hunterkai policy accept` is a person's step at a terminal (never over MCP, never
  in a non-interactive run): it shows the policy as the engine reads it and, on yes, writes an
  acceptance record beside it (`<stem>-acceptance.json`) with who accepted it, when, and
  `blake3-` and the BLAKE3 hash of the policy's LF-normalised bytes. A policy is in force only
  when it is valid, not a draft, and its current hash is the one the record names. A draft, an
  unaccepted, a changed or an invalid policy counts for nothing: no finding and no declared check
  comes from it. The ledger's config rows say which (`ignored-unaccepted`,
  `lapsed-policy-changed`, `ignored-invalid`, `honoured`).
- **Violations.** A route that requires authentication without an authentication or role check
  (`policy.missing-authentication`, class `broken-auth`), one that requires a role without a role
  check (`policy.missing-role-check`, `bfla`), and a read by a request key of a model the policy
  names without an ownership filter or check, on a route its `except` patterns do not match
  (`policy.missing-ownership-check`, `bola`). Each is a finding at **Plausible** with the blocking
  cause `policy-pilot`: route checks are found without control flow, so the policy layer is a
  pilot and no policy finding is raised above Plausible. Its notes name the policy rule, the
  route, the checks found and the object read; its cone signature covers the route's checks and
  the policy rule, so a dismissal lapses when either changes.
- **Drafts.** `hunterkai policy init` writes the draft the engine builds from a scan's inventory
  (`policy_draft`): each route's suggestion is what it carries today, or what its siblings carry
  when a pointer says it lacks it, or `public` for a reviewer to confirm; routes under one path
  segment that agree share a `<prefix>/**` rule; models some route already checks get ownership
  rules. Repository strings appear only in escaped YAML scalars, and the draft is always a valid
  policy marked `draft: true`.

The text and Markdown reports end with a routes section (the policy's state, at most 50 routes
with their checks and object reads, at most 20 pointers, the unresolved registrations). JSON
carries the inventory under `route_inventory` and SARIF as the run property `hk.routes`, never as
results: whole while it fits (JSON: 2,000 routes, 1,000 pointers, 1,000 unresolved registrations
and 64 checks and object reads per route; SARIF: 200, 50, 50 and 16), otherwise a bounded summary
with every count, `complete: false` and `full_inventory`, which names the run's `inventory.json`.
Repository strings in both are secret-masked and escaped. The `inventory` method serves the whole
inventory a page at a time ([`rpc.md`](rpc.md), sections 3.22 to 3.24). The coverage ledger's class rows for `broken-auth`, `bfla` and `bola` say how the policy
checks them.

### Findings behind a check for administrators

A finding stays listed, at its tier, when every route to it asks for an administrator and for nothing
else. Such a check could hold a finding back only if two things were known, and the code shows neither of
them reliably.

**That only administrators get there.**

- The inventory finds a role check by its shape, without control flow, and does not say which role it
  asks for. A function that only notes the role, one that turns a single role away and a test behind
  the sink are role checks to it, like one that lets only administrators in. A check of the project that
  loads the user's record into a variable of its own, or compares the user's role with an argument, is at
  most listed by its name or as a sign-in check, and a name proves nothing.
- Not every way in is known. A finding keeps at most nine places its data comes from, and a place in a
  function that several handlers call has no route of its own.
- The role may come from a request header that a proxy sets, or from a value that other middleware put
  on the request. The check is worth no more than that place.
- An administrator can be made to send the request. A browser can send the session along with a link or
  a form of another site, and then somebody without any role chooses the data. For an open redirect, or
  a page that shows request data, the administrator is the one under attack.

**That an administrator gains nothing.**

- Whose administrator it is cannot be read. In some applications everybody who opens a team or an
  organisation is its administrator. In others there is a rank above, or every permission is given by
  itself: Django's `is_staff` opens the admin site and gives no permission. To reach another team, a
  higher rank or something one has no permission for is a real weakness.
- Most classes give more than a role does. Command, code and template injection, SQL injection,
  deserialisation, path traversal, dangerous uploads, external entities, prototype pollution and request
  forgery give power over the server, its data or its network. Mass assignment reaches the fields that
  keep ranks and teams apart. Only query operators and slow patterns may give an administrator of the
  whole installation nothing more, and that depends on what else the role may do.

A finding held for this reason would also have to come back when somebody weakens the check, and the
evidence of a finding does not cover the body of a check that is written elsewhere (section 12). So a
check for a role alone never holds a finding back. The routes section of the reports names the checks for
a reviewer who knows the roles, and a dismissal keeps what the reviewer decides: it lapses when a check in
front of the route is removed or the route asks something else of it (section 12 lists what it cannot see).

A check that is given the value itself is read as a check of that value. When the engine cannot work it
out, it holds the finding at Plausible (section 5, "Undecided checks"): `if (req.user.role !== role) return`,
where the request names the `role` that reaches the sink. What the signed-in user answers, as in
`req.user.can("ping", host)`, holds nothing, because it is about the user.

## 12. Reserved formats

The published output formats keep their names and values once released, so the fields that
later features fill exist now, with the names and values they will keep. Every reader accepts every value
listed here, in Rust (`hunterkai-core`) and in TypeScript (`packages/hunterkai/src/types.ts` and
`src/engine/schema.ts`). A value marked **reserved** is one nothing produces yet. [`rpc.md`](rpc.md)
("Reserved format fields") gives where each one appears on the wire.

### Language bands

The coverage ledger lists a **band** for every language that has analysed files
(`CoverageLedger::languages`: `language`, `band`, and the number of analysed or partially
analysed files). The values are `deep`, `table` and `preview`:

- `deep` is produced today, for Python, JavaScript and TypeScript (and for the Vue and Svelte
  components whose scripts are analysed as JavaScript or TypeScript): the language is lowered to
  the IR and goes through the whole pipeline.
- `table` (reserved) is analysis driven by tables of library knowledge, without the whole
  pipeline.
- `preview` (reserved) is a language analysed as a preview only. A finding in a file of a preview
  language is capped at Plausible, with the blocking cause `preview-language`
  (`LanguageBand::blocking_cause`). The tiering rule that applies it is added with the first
  language of that band, since no candidate knows its file's band today.

### Planned languages

Files of languages HunterKai plans to analyse but has no profile for are listed in the ledger as
present but not analysed: row status `not-analysed`, with `what` set to `<language>: no
profile`. The language comes from the file extension (`hunterkai_core::PlannedLang`):

| Language | Extensions | `what` |
|---|---|---|
| Go | `go` | `Go: no profile` |
| Java | `java` | `Java: no profile` |
| PHP | `php`, `phtml` | `PHP: no profile` |
| C# | `cs` | `C#: no profile` |
| Kotlin | `kt`, `kts` | `Kotlin: no profile` |
| Ruby | `rb` | `Ruby: no profile` |

The universe skips such a file as an unsupported language, and the ledger builder gives it the row
kind that means "present, not analysed in this version" (templates and infrastructure as code use
it too). A file skipped for another reason (ignored, too large, unreadable, in a vendored
directory) keeps that reason. These files have no band, since none was analysed.

### Derivation

Scan results and verify bundles say how they were derived: `derivation` is `cold` (every result
was derived from the files of the scan, with nothing reused) or, reserved for a later cache,
`warm`. Every scan is cold today, and `verify` always re-derives cold: a bundle that says `warm`
is checked against a cold re-derivation, never against another warm one.

### Occurrence ids

A finding's occurrence id (`hk1-` and 24 hex digits, `hunterkai_core::occurrence`) names it
across scans and edits, so review records and diff scans key on it. It hashes stable tokens
only, never a line number or an offset: the rule id, the path, the enclosing symbol, the reported
statement, the root cause and an ordinal among findings that agree on all of these, in the order of
their sink spans.

The statement is read from the file as a whole, without what is only layout: comments, white space,
also inside a string, the backslash of a continued line, and the comma that formatters put before a
closing bracket on a line of its own. (In a statement of more than 64 KiB, such as a table of data,
only white space is left out of the rest.) A function written inside it, such as the callback that gets the
output of a command, is left out: it runs when the reported call is done, and what it does is not what
was reported. A secret in the statement is hashed with it, so a secret rule of a later release changes
no id; the mask of a secret in a report holds a hash of it too.

For a flow the root cause is its source atom, never the source site its witness starts at: the
witness search may start the same flow at another site of the same atom when unrelated code
changes, and the finding is the same. A flow that is in test scope only because its source is
test code (section 1) has a root cause of its own, so a unit test that hands the same source to
the same sink never takes, or shifts, the id of the production finding. A misuse finding, a
review pointer and a policy finding name their site's own symbol and text as their root cause.

Symbols enter ids and cone signatures without the counters that tell functions of one name
apart (`app.get#3`, the fourth callback without a name that is passed to `app.get`), so a route
added above others changes no id and lapses no record. What names such a callback where it is
written enters a flow's id in the counter's place (`hunterkai-engine::callbacks`): the first other
argument of the calls it is passed to, a string before a name (the path of a route), and the
strings of the object literal it is written in (`{ method: "POST", url: "/run", handler: ... }`).
So the finding of one route never takes the id of another route with the same statement,
wherever the two stand, and when the path of such a route changes, its finding has a new id. Everything
else written there, such as the checks in front of a handler, enters the cone signature: the id
stays when a check is added or removed, and the review records lapse. In an id, a function with a
name of its own is known by that name; the routes that it handles enter the signature alone. What is
written there is read as the languages read it, whatever the line ends of the file are; a function of
the file is named without its module, and a relative import by the last name of its path.

Findings that agree on every field, in callbacks that nothing names (two handlers passed to
`app.use`), are told apart by their order alone, so when one is added or removed, or two change
places, an id may pass to another of them. The cone signature of each says how many there
are, and their review records lapse when that number changes instead of covering another
finding. When two change places, or one replaces another in a single change, the number stays:
a record written before then covers the finding that has the id now, unless the code on their way to
the statement, or what is written next to the two callbacks, differs. Misuse findings with the same
statement in callbacks have the number alone: their ids name the callback by its symbol only.

The ids follow a named scheme, `occurrence_scheme`: `v2` today, in the scan summary, the stored
run, the JSON report's `meta` and the SARIF run property `hk.occurrence_scheme`. A report or
stored run that names none has `v1` ids, which also hashed a flow's source site. Ids of two
schemes are never compared: diff scans count base results of another scheme as incomplete
(section 10), and the verify pipeline key covers the scheme (section 9). Records written for
`v1` flow ids match no `v2` finding, so their findings show as open until the records are
written again.

### What a record outlives

A review record names the finding by its occurrence id and holds while the finding's **cone
signature** (`cone1-` and 24 hex digits) is the one it was written with. For a flow the signature
hashes (`hunterkai-engine::records`, `hunterkai-engine::program_facts`):

- the source atom, and the code on the way to the sink: every step of the witness, read like the
  statement of an id, with the function it is in. A step that is part of the next one is read with it;
- the sink atom and the function of the sink, whose statement is in the id;
- the other places whose data reaches the sink (`other_sources`), each with its code and function;
- around each of these places, the routes of the handler it lies in, whether the handler has a name or
  not: the method and the path of each, and the checks that the route inventory (section 11) knows in
  front of it. A check counts by its name and by the code with which the route asks something of it: a
  decorator, the call that makes it (`requireRole("admin")`), a list of check classes, and what is
  written in the registration or in the handler;
- the checks and sanitizers on the chop;
- whether the evidence itself keeps the finding at Plausible;
- how many findings only their order tells apart from it.

A misuse finding has the last two, its rule and its function. Functions are named without their module
and without counters; only the checks that a flow finding counts and does not name (section 5, Witness
cost) enter with the modules of their functions. The kinds of the steps, the engine's own words and the
mark of a rule held for review stay out: a later release may change them, and the code is the same.

| Change | The record |
|---|---|
| Comments, white space, line ends, a call broken over several lines | holds |
| Lines above or below, other code of the same function, another finding, another file | holds |
| The callback that gets the result of the reported call | holds |
| A route of another handler, a function or a unit test is added, or a function moves within its file | holds |
| A file on the way is renamed or moved, but not the file of the reported statement | holds, when the data comes from one place; see below for several |
| Middleware of a whole application or router whose purpose the engine does not know, such as a logger | holds |
| A statement that the data passes through, from the source to the sink | lapses |
| The name of a function that the data passes through | lapses |
| A check or a sanitizer on the way is added or removed | lapses |
| A check in front of the route is added or removed: a decorator, a dependency in the route's decorator or one that the engine knows as a check, middleware of the route, or middleware of the application that the engine knows as a check | lapses |
| The route asks something else of a check: another role in `requireRole("admin")`, another permission in a decorator | lapses |
| The method or the path of the route changes, also because its file moves where files are routes, or its handler gets one more route | lapses |
| Data reaches the statement from one more place, or from one less | lapses |
| The finding was Plausible for a reason in its evidence and no longer is, or the reverse | lapses |
| Production code starts to run a finding that was test code | lapses |
| A finding just like it, which only its order tells apart, is added or removed | lapses |
| The reported statement (other quotes around a string too), its function's name, its file's name or folder, the kind of the source, or, in a handler without a name, the path of its route | the finding has a new id and is open; the record has no finding |

What the signature cannot see, so a record outlives it:

- a check in front of a handler that only calls the function holding the whole way, such as
  `(req, res) => ping(req, res)`, a wrapper around the method of a controller, or a view that returns
  the answer of a helper: no source, step or sink lies in that handler, so its routes and checks are
  not in the signature;
- a further way from the same place into the same statement: the evidence shows one way from each;
- the code of a check that is written elsewhere: the body of `requireRole`, the call that makes a check
  in another file (`exports.staff = requireRole("staff")`), or an attribute of a class that a base
  class reads, such as the permission a view requires. What counts is its name, its place, what the
  route asks of it, and what the engine decides about it;
- a dependency that the engine does not know as a check, when it is a parameter of the handler or
  given to a whole router;
- a value that stands elsewhere: the record of a misuse finding covers the reported statement, not the
  constant it names, so it outlives `ALGORITHM = "sha1"` becoming `"md5"`, and so does the record of a
  flow for a constant that is not on the way of the data;
- middleware of a whole application or router whose purpose the engine does not know: it may be a
  check all the same. The same holds for such middleware that a route is given in a list of another
  file;
- a check in front of a handler with a name when the route inventory has no route for it, for example
  because the function that registers the route takes the application as a parameter, or because it is
  test, fixture or example code, which the inventory leaves out (section 11);
- a ninth place besides the source (section 5).

A record can also lapse once although nobody touched the code of its finding, when the data comes
from several places. The evidence shows one way, as a rule the shortest, and of equally good ways the
one from the place that comes first, by file name and position. So it can start at another place when a
file with one of them is renamed, or when two routes of a file change places. Of more than nine places a
finding keeps those the search meets first, and these can be others then, too.

### Atom origins, provenance and the cap

An atom's `origin` says who wrote it:

| Origin | Meaning | Blocking cause |
|---|---|---|
| `builtin` | a hand-written atom in the spec packs | none |
| `user` | an atom the user wrote and has not accepted | `unaccepted-atom` |
| `heuristic` | a naming heuristic of the packs | `heuristic-source` or `heuristic-sink` |
| `drafted` (reserved) | drafted from a library's documentation, not reviewed by a person | `unreviewed-atom` |
| `proposed` (reserved) | put forward for acceptance, not accepted | `proposed-atom` |
| `witnessed` (reserved) | learned from observed behaviour | `unreviewed-atom` until its own rule is written |

**The cap.** A finding that rests on an atom of a reserved origin, or on a file of a preview
language, is capped at **Plausible**, with the cause of the table (or `preview-language`): it is
never a candidate, and no judge's claim atoms raise it (they raise Candidates only). The
tiering rules apply it to flow candidates from their own atoms (`AtomOrigin::reserved_cause`) as a
second line, whatever the flow analysis decided; a last guard (`tiering::cap_reserved_atoms`)
applies it to every record, whatever its claim type, when the records are numbered; and a claim
atom that cites such an atom as its source is refused. When atoms of
several reserved origins are present, the cause that comes first in `BlockingCause` order is
reported (`unreviewed-atom` before `proposed-atom`), so the answer does not depend on the order of
the atoms. A `witnessed` atom has no cause of its own because nothing says yet what would let a
finding rest on it; until that rule is written down, it is treated as unreviewed.

**Provenance.** An atom that is not built in may carry a `provenance` object beside its `origin`,
with the optional fields `model`, `prompt_hash`, `run_id` and `docs_url`. It is absent for
built-in atoms. Its values are text the engine stores and prints, never acts on: `docs_url` is not
fetched, since the engine makes no network call of its own, and every field is escaped like any
other string of a record.

### State directory version

The state directory holds a `state-version` file at its top: the version in decimal and a newline
(`1` today; `hunterkai_ledger::STATE_VERSION`). `StateStore::open` reads it first:

- a missing file means version 1, the layout of every directory written before the file existed;
  the engine writes the file when it can;
- the current version, or any older one, is accepted;
- a newer version is refused with a message that names the version and the way out (upgrade
  HunterKai, or point `HUNTERKAI_STATE_DIR` at another directory), and nothing is read or written;
- a file that is not a regular file, is too long or does not hold a positive whole number is
  refused as unusable, never guessed at.

The file is not covered by a MAC: it holds no result, and anyone who can edit it can also delete
the MAC key. The npm CLI reaches the engine's files only through the engine, so the engine's refusal
(`initialize` fails with `invalid_params`, and the one-shot commands exit with status 3) is how
the CLI refuses too.

## 13. Profiles and measurement

### The scan profile

Every scan writes `profile.json` into its run state (`hunterkai-engine::profile`): where its
time and memory went, per stage of the scan and per sub-stage of the flow analysis. It is a
measurement of one run on one machine, written after `timings.json` and before `scan.json`; no
finding, ledger, slice, graph, inventory, bundle or report holds any of it, and the engine never
reads it back, so the deterministic outputs stay byte-identical whatever the profile says (an
engine test scans the fixture corpus twice and compares them).

The scan marks where each of its stages starts; a stage ends where the next one starts:
`setup` (spec packs, scan root, state directory, scan lock, run directory), `universe`,
`configuration` (in-tree configuration, route policy, analysis jobs), `workers` (parsing,
lowering and the misuse rules in the analysis workers), `imports`, `imported-test-code` (test
files that production code imports, checked again by the workers), `setting-defaults` (files with
findings that a setting holds back, checked again with what the other files give the setting),
`gather`, `flow` (the flow analysis with the route inventory), `route-policy`, `records`,
`slices`, `graph`, `diff`, `ledger`, `columns`, `verify-bundle`, `run-state` and `reports`. The
misuse rules run inside the workers, so their time is part of `workers`.

Freeing what the flow analysis no longer needs takes a while on a large scan: millions of small
allocations. So once the flow result is out, the lowered modules and the tables the analysis built
for itself (its binding tables and facts, sources, summaries, taint masks and the graph's edges and
indexes: everything it owns outright) are dropped on threads of their own (`flow-release` and
`ir-release`, `hunterkai-engine::release`) while the later stages run. What borrows the modules or
the spec packs (the program's indexes, the call and sink tables) is dropped on the analysis thread.
The flow result follows (`result-release`) once the ledger is built, before the run state is
written. The scan waits for these threads before it returns, so no release outlives its scan: a
process that runs one scan after another (`serve`) never holds an earlier scan's structures, and no
thread is still freeing memory when the process exits.

During the flow stage, the flow analysis marks its own sub-stages, nested steps and parts
(`hunterkai_flow::stages`, below), on the same clock. Each entry of the profile sums every time
its stage, step or part ran (`entries`; the binding stages run once per binding round):

| Field | Meaning |
|---|---|
| `name`, `kind`, `depth` | the stage's name, or a nested step or part after its parents' names (`witness-search/witnesses/searches`) |
| `wall_us` | wall time |
| `cpu_us` | CPU time of the engine process meanwhile, every thread |
| `worker_cpu_us` | CPU time of the worker processes the engine waited for meanwhile (stages of the scan only) |
| `rss_start_bytes`, `rss_end_bytes` | the engine's resident memory when the entry first started and last ended |
| `peak_rss_bytes`, `raised_peak` | the engine's peak resident memory so far when the entry ended, and whether that peak grew while it ran (then it is the entry's own peak; otherwise its own peak was at most the peak before it) |

`totals` gives the whole scan (wall and CPU time, the engine's peak, and the sum and the largest
of the workers' own peaks, each read as a worker retires: the sum is an upper bound of what the
workers held at once); `work` the files, modules and candidates; `flow.counters` and
`flow.capped` the flow's own work counters and the bounds it reached; `measures` what the
platform reports and how; `profiler` how many readings were taken and the time they took, which
is the whole cost profiling adds: a reading is a clock read and, on Linux, one or two small
`/proc` reads, taken a few dozen times per scan, and `profiler.flow_self_us` next to the flow
stage's `wall_us` gives their share of the flow's time.

What the operating system lets the engine read without unsafe code:

| Measure | Linux | macOS | Windows |
|---|---|---|---|
| Wall time | yes | yes | yes |
| CPU time of the engine process | yes (`CLOCK_PROCESS_CPUTIME_ID`) | yes (the same clock) | no |
| CPU time of the workers | yes (`cutime` and `cstime` of `/proc/self/stat`, in clock ticks) | no | no |
| Engine resident memory, now and peak | yes (`VmRSS`, `VmHWM` of `/proc/self/status`) | no | no |
| Each worker's peak resident memory | yes (`VmHWM` of `/proc/<pid>/status`, read while the worker still runs; a worker that crashed has none) | no | no |

Where a measure is not available the profile says so (`measures`) and leaves its fields out; it
never fills them in with a guess. The engine's peak is its process's own high-water mark, so in
a long-running `serve` process it also covers earlier requests.

### Flow sub-stage map

`analyze_with` (`hunterkai-flow`) runs these sub-stages in this order. Binding's tables, call
resolution and the searches and chops of the witnesses spread their work over up to
`FlowOptions::threads` threads (the engine passes the scan's `--threads`, by default one per
core, at most 64; see "Threads of the flow analysis" below); every other sub-stage runs on the
analysis thread. The map
names each one's inputs and outputs (the real data structures), what it reads from the stages
before it, and what makes it depend on the order of its work. That is the contract work on a
stage (making it faster or parallel) must keep: every output is deterministic and byte-identical
at any thread count, including where a work bound cuts it.

A sub-stage that runs in parallel (`hunterkai_flow::parallel`) builds what every item reads
first, on the analysis thread, then splits its items into fixed chunks that the threads take in
turn, each chunk's results written into that chunk's own slots: a chunk's results depend on its
items alone, never on which thread took it or when. A thread may remember lookups it made (a
memo), as long as a remembered answer is the one a fresh lookup gives.

Shared state across stages:

- **`Tables`** (`resolve`): the path table (`PathTable`, interned API paths, `PathId` in order of
  first interning), the name table, the slot table (field, module-level name and captured
  variable slots, numbered after the values: slot nodes follow value nodes) and the resolution
  caches. It is extended by every stage from `binding-tables` to `graph-build`. Ids depend on the
  order paths and slots are first created, and later tie-breaks use them: a value keeps at most 8
  paths, the first to arrive, and of one set merged at once the smallest `PathId`s; a full value
  drops later arrivals (`facts::merge_sorted`). A parallel stage that interns must give every
  path the id the sequential order gives it, and must give a value its paths in the sequential
  order.
- **`NodeFacts`** (the `Facts` of each graph node: paths and entities), **`Static`**,
  **`RulesOut`** and the **`CallInfo`** list are written by binding and call resolution and only
  read afterwards. Facts, call models, name resolutions and masks that are equal are kept once,
  with an id at each node or call ("The tables of the flow analysis", below). Such an id depends
  on the order of the work; it is compared only for equality and never leaves the table.
- **`Graph`** is built by `graph-build` and changed only by `argument-refinement` and
  `summary-edges` (each rebuilds its forward and backward indexes, `Graph::finish`). After
  `summary-edges` no edge is added, so the edge list gives back the room it kept for growth
  there, before the propagation and the witness searches, where the analysis holds the most
  memory. The per-function summaries and the lists of the closure index that only the summaries
  read are let go there too.
- **Budgets** (`WorkBounds`) are deterministic counts. Where one is shared by many pieces of
  work, the piece it cuts depends on the order the pieces spend it, so a parallel version must
  either keep the sequential order of spending or show that the cut cannot move.

| Sub-stage | Code | Inputs | Outputs | Order dependence |
|---|---|---|---|---|
| `program` | `program::Program::with_bounds` | the lowered modules | `Program`: modules sorted by path; global ids of functions, values, calls, stores and classes; name and export indexes | ids are prefix sums over modules in path order; `max_program_values` leaves out whole modules in path order and lists them |
| `binding-tables` | `Tables::new`, `bind::Static::build` | `Program`, spec packs | `Tables` (static slots), `Static` (class hierarchy, import and name resolutions `res`, value dependencies, annotations, `this` owners) | interns paths and creates slots in function and value order |
| `binding` (per round) | `bind::Rounds::run` | `Static`, the parameter types of the previous round | `Bound`: `Facts` per node, visits, capped values | a FIFO worklist over values, stores and slots; facts only grow, capped per value at the first arrivals (of one merged set, the smallest `PathId`s); slots and paths are created on the way; `max_binding_visits` cuts in worklist order |
| `binding-rules` (per round) | `rules::apply_rules`, `merged_typings`, `typing_key` | `Bound.facts`, `Static` | `RulesOut`: typed parameters, parameter sources, route facts, registrations; the next round's types | rules apply in pack and program order; rounds repeat until the typing key is unchanged or `max_binding_rounds` |
| `call-resolution` | `calls::resolve_calls` (parts `inputs`, `lookups`, `sites`) | `Facts`, `Static` (with the class hierarchy's index of methods by name), `Tables` | `CallInfo` per call site: targets with ports, edge tier, resolution, callee paths, propagators, sanitizers, rule callbacks | each call site from the bound program alone: chunks of 1,024 calls on the stage's threads; first, on the analysis thread, the calls that build decorators and the import reach of the name matches (resolving imports only fills the tables' caches) while a helper lays out the call list, then the spec models of every callee path and the source matches of every result path, asked once per family and path on the threads; a name match stops counting at the targets it keeps, past `k_max` |
| `sink-sites` | `sinks::find_sinks` | `Facts`, `CallInfo`, sink atoms | `SinkSite` list (atom, site, dangerous values, conditions, spreads, extra taint) in program order | per site; extends the path table |
| `served-paths` | `symbolic::PathEval`, `served::served_roots`, `attach_served_sites` | upload sites, `Facts`, `CallInfo`, `RulesOut.registrations` | served roots; `SinkSite.served` set, other upload sites dropped | each evaluation has its own step budget; roots beyond `MAX_ROOTS` are dropped in order |
| `request-forgery` | `request_forgery::applications`, `csrf_pointers` | import graph, `Facts`, `CallInfo`, CSRF rules | applications (weakly connected import parts); `AssistPointer` list | pointers capped in program order |
| `sources` | `sources::find_sources` | `Facts`, `RulesOut`, typed parameters | `SourceFact` list (node, atom, classes, heuristic) | per value; extends the path table |
| `graph-build` | `graph::build` | `Facts`, `Static`, `CallInfo`, `Tables` | `Graph`: edges (`EdgeList`: kind, tier, gate, keep mask), forward and backward indexes, the home function of each node | edges in function, value and call order; edge order is the walk order of every later stage |
| `argument-refinement` | `arguments::refine`, `lengths::settle`, `texts::settle`, `facts.resize` | `Graph`, sources, `CallInfo`, sink sites | field-wise parameter edges (`ParamField`); what a number clears, taken from the edges into the length of a text or a list; the NoSQL class taken from edges and sources that give texts; `NodeFacts` sized to the graph | per parameter; `MAX_EDGES_PER_PARAM` falls back to the whole object; the texts in a scan with a NoSQL sink only, each edge a few times |
| `summaries` | `summary::compute` (parts `inputs`, `components`) | `Graph`, `CallInfo`, `SinkSite`, `Static` | `Summaries`: per function and port the return, side-effect and sink facts; capped functions; visits | strongly connected components callee-first (Tarjan), each to a fixpoint (`max_summary_iterations` times its size); one global `max_summary_visits` spent in component order, after which every later component is conservative |
| `summary-edges` | `summary::add_summary_edges` | `Summaries`, `CallInfo` | summary edges at call sites with targets of the scan | per call site |
| `propagation` (step `mask-propagation`) | `propagate::propagate` | `Graph`, seeds from `SourceFact` | `Masks`: up and down class masks per node, seeds, visits | a FIFO worklist that follows stores into shared state last; what reaches a node, and what reaches it up, is the least fixpoint, independent of order, unless `max_propagation_visits` cuts it; what is recorded down as well (a fact that is up already is not) and the visit count depend on order |
| `sink-firing` | `sinks::fire` | `SinkSite`, `Masks`, `Graph`, `CallInfo`, `Facts` | `Firing` list (site, class, start node, position, field match) in site order | per site |
| `witness-search` (step `witnesses`) | `witness::candidates` | `Firing`, `Masks`, `Graph`, `Summaries`, `SourceFact`, `RulesOut` | `FlowCandidate` list with `ChopChecks` | see below |
| `stored-values` | `stored::candidates` | the above, stored-write and stored-read rows | `xss-stored` candidates | writes and reads walked under `max_stored_visits` in program order; its own write and read witness searches (each a `witnesses` step, spending from the scan's witness budget after the main search) and one `mask-propagation` step from the stored reads |
| `call-graph` | candidate sort, `callgraph::build` | candidates, `CallInfo`, `RulesOut.routes` | candidates in their total order; `CallGraph` | the sort is a total order; calls listed in program order up to `max_call_graph_edges` |
| `accounting` | `unmodelled`, `frameworks` | `CallInfo`, `Masks`, imports | unmodelled library calls, detected frameworks | sorted outputs |
| `inspection` | the caller's closure (the engine's route inventory) | `ProgramView` (`Tables`, `Static`, `Facts`, `CallInfo`, `Masks`) | the caller's result | the inventory's own work bound, in route order |

**The witness search** (`witnesses` step, parts in this order):

1. `index`: the source index by node, what the chops are asked about (listed once per scan, by
   the first run that needs it) and the (class, sink site) groups of the firings, in `BTreeMap`
   order, each with its start nodes sorted.
2. `searches`: one backward search per group over the values that carry the class, in rounds
   that admit weaker edge tiers only while a root cause is still missing. Before a class's
   first search, one pass finds which root causes may reach each start node of the run's
   groups of the class, the bound that lets a search end early: it walks back from those start
   nodes over the edges the class follows, stopping at roots as the searches do, and propagates
   the root causes forward over that region only, once per layer of stores into shared state,
   one strongly connected component at a time. A pass its visit bound
   (`max_propagation_visits`) does not cut gives at the start nodes exactly what an unbounded
   propagation over the whole graph gives; a pass cut there marks every start node with a root
   cause it does not track, so no search of the class ends early, and writes the
   `max_class_key_visits` capped row of its stage. The bound counts the pass's own visits, at
   most four per node of the region, so a region of up to 12,500,000 nodes is never cut at the
   default bound. The scan profile records the most visits a pass took
   (`max_class_key_visits`), cut or not. The class's searches then walk a copy of that region
   laid out for them (`class_region`): its nodes numbered from 0, each with its links to the
   values before it, and one list of waiting states per path cost. The scan's witness searches share
   `max_witness_total_steps`: the main search may spend half of it (all of it
   when the stored stage cannot run), the stored write search half of what is left after it,
   and the stored read search the rest. Within a search, each group gets the budget left
   divided by the groups still to come, in group order, so how much a group may spend depends
   on what every group before it spent; a group's first search also stops at
   `max_witness_steps`. Groups cut before every root cause had its witness are searched again,
   in passes that double their steps, in group order, while the budget lasts. This sequential
   fair share decides which groups end without a witness when the budget runs out. A search
   reads only its class's root causes, its start nodes and its bound, and one that ended
   before its bound takes the same steps under any bound at least that large: so a group with
   the class and start nodes of a group searched before without a cut (several sink atoms on
   one construct) takes that search's result when its own bound allows those steps, and is
   charged the same steps, so every share, cut and counter is what its own search gives. In the
   same way a search may be made ahead of its turn, on another thread, and is taken in its turn
   only when the group's own bound gives the same one ("Threads of the flow analysis", below).
3. `expansions`: the summary edges of each witness expanded into the callee's own steps, each
   within `max_witness_steps`, from what the searches left of the budget, in group order.
4. `chops`: the chop of each witness (guards, sanitizers and partial regions on its path), with
   fair shares and doubling passes as for the searches.
5. `records`: the candidates, in the order the searches found the witnesses, each still with
   the ids of its steps and checks.
6. `merge`: one candidate per construct, class and root cause. The steps and checks of the
   candidates kept are then put into words; the stored-values stage does so only for the pairs
   of a write and a read it keeps.

A search itself is deterministic given its share (ties break on edge tier, path length and node
id); what couples the groups is the shared budget and the order in which the expansions and
chops spend the rest.

### Threads of the flow analysis

`FlowOptions::threads` is how many threads the flow analysis may use: the scan's `--threads`
(`ScanConfig.threads`), so one per core by default, at most 64. The sub-stages above still run
one after the other on the analysis thread. A sub-stage shares out only work whose pieces are
independent, and puts the results together in a fixed order, so every output is the same at
any thread count; at one thread no helper thread is started.

- `binding-tables`: the class hierarchy and the name resolutions run on the analysis thread in
  function and value order, since they intern paths and names and create slots. Meanwhile the
  parts that read only the program run on helper threads, by ranges of functions: the value and
  store dependency lists, the `this` facts, and the IR decoded once for the binding rounds (per
  value what its facts are computed from, per call its callee, receiver and first argument).
  The ranges are put together in function order. The decoded IR is dropped when binding ends.
  The resolutions themselves stay in order but repeat less: a top-level name or import
  resolution that ran without a cut and without a path over the length bound is remembered
  (resolving it again would do no new work and give the same answer) until a module-level name
  slot is created, and importers under the same configuration files share their path-alias
  answers.
- `binding`: each round is the first-in, first-out worklist of the table above, on the analysis
  thread. Its order is part of the result (which paths a capped value keeps, the ids of paths
  and slots, where `max_binding_visits` cuts), so a round is never split. Every value, store and
  slot is worked on once before anything a round queues; that first pass is counted off, not
  queued. A round's buffers and the facts of a round that is not the last become the next
  round's, cleared.
- `call-resolution`: chunks of 1,024 call sites on the threads (`hunterkai_flow::parallel`),
  after what every call reads is built on the analysis thread (its row in the table above).
- `witness-search` and `stored-values`: the searches and chops of each witness run. They share a
  budget that is spent in group order, and what a group may spend decides where it is cut, so the
  threads work **ahead of the budget**. The groups of a class are searched side by side, each
  under a bound known before the batch starts, and nothing is charged. The analysis thread then
  goes through the groups in order, gives each its share and charges its steps. It takes the
  search made ahead when the group's own bound gives the same one: any bound that allows its
  steps when it was not cut, that very bound when it was. Otherwise it searches the group again,
  in order. A share only grows from one group to the next, since no group spends more than its
  own, so the first group's bound is one every group of the batch may spend; in the passes that
  double, a batch holds only the groups whose doubled steps the budget surely covers. Results,
  shares, cuts and ledger rows are therefore those of one thread, also where the budget runs
  out, and the steps taken in vain are at most the run's budget once more. Chops go the same
  way, with at most 16,384 steps each ahead of their turn. Each thread needs a scratch over the
  class's region: the threads after the first take at most 64 MiB for theirs together, and a
  class with little to search is not shared out.

Inside a round, the cost of a visit is kept down without touching the order: a derived path
(`b.x`, `b()`, `b.[]`) is remembered by its base and name, so asking again gives the same id and
counts a path over the length bound again; the resolution of a name value is an array lookup by
node; a merge that adds nothing is seen without a copy, and facts that are one path alone, as
most are, are found by that path; and per-node flags say which of a node's lists are not empty.
The edges found while binding are kept once each, in one list of pairs for the whole program: a
node holds the id of its last edge and each edge that of the next one of its node, so a node
without edges costs four bytes, the order edges were added in is kept, and adding one costs a
look at the node's edges when it has at most four, and one hash lookup however many more it has
(every entry of a wide literal read with a key of unknown value).

The flow crate's own tests run the shared-out work in shuffled orders and at several thread
counts and compare the whole result, counters included, with a run on one thread.

### Speed and memory

What keeps a scan fast and its memory within reach. None of it changes an output: the records,
the coverage ledger and the reports are the same with or without each measure, at any thread
count. There are four exceptions, all only where a bound is reached: the two memory budgets
leave work out, with ledger rows; a class's key pass is cut on other programs than a propagation
over the whole graph would be (the witness searches, below); the less memory a worker needs for a
file, the fewer files reach the memory cap of a worker and get its `capped` row; and the faster
the patterns of the code rules are matched, the fewer files reach the time limit on that.

- **Spec lookups.** An API path pattern matches a path by reading the path's segments in place,
  and a `**` backtracks only to the most recent `**`, so one match costs at most the pattern's
  segments times the path's. A pattern table keeps its wildcard rows by the literal their first
  segment must hold, so a lookup tries only the rows that can match the path's first segment.
  The flow analysis asks the spec packs about each interned path once per scan (the source
  atoms of a path, the sink atoms of a callee path, the request-forgery rules of a path): a
  lookup depends only on the path's text and the packs, and an interned path's text never
  changes. A derived path is built in one reused buffer and copied into the path table only
  when it is not there yet.
- **Modules on their way from the workers.** A worker's answer is JSON, but for the lowered
  module, by far the largest part, which follows in a binary form (`hunterkai_ir::binary`):
  every distinct text once, numbers and positions in as few bytes as they need. It takes far
  fewer bytes than the JSON form and less time to read. Each worker has a thread of the engine
  that reads its answers, so the modules are read side by side and each takes its file's place in
  the results. The bytes come from a process that ran a grammar on hostile input,
  so reading them trusts none: lengths are checked against the bytes left before anything is
  allocated, the memory one module may take, the nesting of its conditions and every id in it are
  bounded, and a message that breaks a rule is a worker that broke the protocol ("Crash
  isolation", above). Nothing read back holds spare room (the JSON part is copied once it is
  read, because its lists grow while they are), and every distinct text of a module is in memory
  once (`hunterkai_ir::Text`, a shared string): a name is read far more often than it is written
  down.
- **The values of the modules.** A scan holds several million of them, so a value's type is kept
  small: its position takes 16 bytes instead of 24 (`CompactSpan`, which gives back exactly the
  span it was made from), and a rare variant that would make every other one larger lies behind a
  pointer. In the same way a list that nearly every function leaves empty takes one pointer there
  (`RareList`). A test holds each size.
- **Reading a file's syntax tree.** After a parse, a unit's tree is walked once and its nodes are
  kept as a list, in the order they begin, each with its kind, field, range, parent and the place
  after its subtree (`hunterkai_parse::NodeList`). Lowering and the misuse rules read this list
  through `hunterkai_parse::Node`, which has tree-sitter's methods and gives its answers. The list
  takes 32 bytes a node. A unit has none, and its nodes ask the tree, past 524,288 nodes (16 MB),
  below 2,048 levels, or when one of its nodes has no text, as a token has that the parser put in
  to go on. The walk that collects what did not parse enters no subtree without an error that is
  too small to reach the depth limit.
- **Matching the code rules.** The rules write their patterns as tree-sitter queries. A worker
  matches them over the list itself, and tries at a node only the patterns that start with its
  kind. The matches, their captures and their order are those of tree-sitter's cursor. Where the
  two could differ, the cursor runs over the unit: a unit without a list, a node that two captures
  fit in a way they do not tell apart, a comment that tree-sitter takes for a field, or nesting so
  deep that the cursor could reach its limit of simultaneous matches, which has its `capped` row.
- **Freeing.** The lowered modules and the analysis's own tables are freed on threads of their
  own while the later stages run ("The scan profile", above).
- **The tables of the flow analysis** hold a few bytes for a node, a call or a function there is
  nothing to say about, and keep what many have in common once:
  - A node holds a four-byte id of its facts (`NodeFacts`), and each distinct facts are kept
    once. Facts a node grew out of while binding are removed when there are as many of them as
    nodes, so a program made to change its facts often takes no more than a constant per node.
    The class masks of the propagation (`Masks`) and what the names of the program resolve to
    (`ResTable`) are kept the same way.
  - Calls that name the same library function share one `CallModel`: the API paths, the rows of
    the spec packs that apply, the library base classes.
  - An edge of the graph takes 16 bytes (`EdgeList`): its two ends, one word for its kind, tier,
    gate and the id of its keep mask, and one for what its kind says. An edge whose mask gets no
    id, after 65,536 distinct masks, is kept whole beside the others.
  - Lists by node or function that are mostly empty cost four bytes where there is none
    (`NodeLists`, `FunctionLists`), and the field reads by base and name are one sorted list.
  - A list that gets long and is kept grows by an eighth of its length, not to twice of it, and
    gives the room back once nothing is added. Each table is let go when the last stage that
    reads it is over.
- **The closure index** hands each captured value on once from a function to each function that
  runs it, instead of all of them again whenever one is added.
- **The end of a scan.** The findings of a large repository can take a lot of memory as JSON
  values. So SARIF and JSON are printed finding by finding
  (`hunterkai_report::write_with_routes`): each is made, cleaned and printed, and its text joins
  the file at its place. Several threads print, a few findings at a time in a fixed order, and
  none runs ahead of the file by more than two such pieces. The bytes are those of the whole
  document printed at once.
- **Records and slices** of the flow findings are worked out on the scan's threads
  (`hunterkai-engine::parallel`), some neighbours at a time, and come back in the order of the
  findings. A slice's node ids are counted out before: one for each step, sanitizer and guard
  its record lists. The threads share one cache of file texts and one of redacted lines, each
  with the budget a single thread would have, and the digests of the statements read so far
  (section 12).
- **How many workers** (`hunterkai-engine::pool_size`). `--threads` is obeyed. Without it a scan
  starts one worker for each MiB of source up to four, and above 16 MiB one for every 4 MiB,
  never more than the machine has cores. When a file crashes its worker or hangs, or files are
  slow, it goes on with up to a worker for every core ("Crash isolation", section 1), so a limit
  on restarts or on slow files is reached no earlier than with that many from the start. A
  worker loads the rules and compiles the code patterns of the languages it meets, and keeps
  both until the last file is read, so workers that find little to do cost memory and processor
  time. The flow analysis, the records, the slices and the reports still use a thread for
  every core. `timings.json` and `profile.json` say how many workers a scan could use at a time.
- **The rules' patterns** are compiled when a rule first tests something with them, and equal
  patterns once (`hunterkai-misuse`, `lazy_regex`): compiled at the start, they were most of what
  a worker held before its first file and of the time it took to be ready. Only the shipped rule
  files are loaded this way; a test compiles every pattern they hold.
- **The witness searches.** A group with the class and start nodes of a group searched before
  without a cut takes that search's result, and a class's key pass walks only the region that
  reaches the class's start nodes ("The witness search", above). The pass and a propagation
  over the whole graph count different visits, so on a very large program
  `max_propagation_visits` may cut one and not the other. Where only the whole-graph
  propagation would be cut, the pass still has exact keys, and searches end early that would
  otherwise run on: they take fewer steps, may count fewer alternatives, and leave more of the
  shared budget to the groups after them. Where the pass itself is cut, its capped row says so.
  The searches of a class nearly always walk the same values, so they share one compact copy of
  the region they may reach: its size follows the class, not the graph, a step reads
  neighbouring memory, and the values waiting at one path cost are sorted together instead of
  kept in a heap. A search clears only the states the search before it reached. The copies are
  kept for groups that are searched again until they hold more links than the graph has edges.
- **The evidence of a finding** (its steps, notes and checks with their files, functions and
  lines) is put into words once the finding is kept. Until the merge, and until a stored write
  is paired with a read, a candidate holds ids.
- **Reading the universe** takes `io_threads` threads (section 1): the scan's thread count, or
  one per core when the scan gives none. That is no measure for speed; it keeps the count to
  the scan's own setting, whatever the environment, and records it.
- **The `hunterkai` command line** loads a command's module only when that command runs, so
  `--help` and `--version` load neither the MCP server nor the model judge.

**Memory budgets** (`hunterkai-engine::budgets`). A scan holds the lowered module of every
analysed file, and during the flow analysis its tables for the whole program, so the memory it
takes grows with the source it analyses and with the values of its program. Two budgets keep it
within reach whatever the size of the repository: `max_source_bytes` and `max_program_values`
(the table below). Each is decided before the work it bounds, from sizes alone and in path
order, so the records are the same at every thread count, and each leaves out whole files or
modules, every one of them with a `capped` row. A file past `max_source_bytes` is not analysed;
a module past `max_program_values` is left out of the flow analysis, while its worker's misuse
and secret findings stay. In both, a later, smaller file or module may still fit. The import
resolution builds its program under the same values budget. Below both budgets nothing is left
out, and no output mentions them. A machine with less memory than the defaults need lowers them
with `--max-source-bytes` and `--max-values`. A scan has no memory or time limit as a whole: a
repository made to use memory, for example one call with thousands of arguments or thousands of
routes that share one very long path, can still take several gigabytes.

The bounds that keep a scan's memory and time within reach, and the setting that spreads the
universe's reads:

| Bound | Default | Set by | When it is reached | Ledger |
|---|---|---|---|---|
| `max_source_bytes` | 314,572,800 bytes (300 MiB) | `ScanConfig.max_source_bytes`, `--max-source-bytes` | the files past it, in path order, are not analysed | each file left out: a `capped` row at stage `parse` naming the bound and its size; `parse:max_source_bytes` counts the files, and the `parse` row is `capped` |
| `max_program_values` | 12,000,000 values; at most 2^30, since value ids are 32-bit | `WorkBounds.max_program_values`; `ScanConfig.max_program_values`, `--max-values` | the modules past it, in path order, are left out of the flow analysis | each module left out: a `capped` row for its file at stage `binding` naming the bound and its size; `binding:max_program_values` counts the modules, and the `bind` row is `capped` |
| a class's key-pass visits | `max_propagation_visits` (50,000,000) | `WorkBounds.max_propagation_visits` | the pass marks every start node of the class with a root cause it does not track, so no search of the class ends early: its searches may take more steps, within their own bounds and the shared budget | `witness:max_class_key_visits` or `stored:max_class_key_visits` counts the classes cut; the profile's `flow.counters.max_class_key_visits` gives the most visits one pass took |
| `io_threads` | the scan's `--threads` when it is given, one per core otherwise, one for a tree of fewer than 256 files | `hunterkai_universe::read_threads` | not a work bound: no output depends on it | none; `timings.json` records it |

### Measuring scans

`scripts/scan-bench.mjs` (Node 22, no dependency, no network) measures scans of directories
with a built engine:

```
node scripts/scan-bench.mjs --engine target/release/hunterkai-engine \
  --threads 1,8 --runs 3 --out bench.json <directory>...
```

For each directory and thread count it runs the given number of one-shot scans
(`hunterkai-engine scan <dir> --threads N`), each into a fresh temporary state directory that is
deleted afterwards; the report goes to the null device. From each run it reads `profile.json`,
`timings.json`, `meta.json` and the coverage ledger's file rows, never a finding. It writes one
JSON document (format `hunterkai-scan-bench/1`): the engine version and pipeline key, and per
directory its analysed code files and lines (counted in the files the ledger lists as analysed
code) and, per thread count, the median, minimum and maximum of the wall time, CPU time, worker
CPU time and peak memory of the whole scan, of every stage and of every flow sub-stage, step and
part, the flow's work counters and reached bounds (and whether they were identical in every
run), and the profiler's own cost. For an engine that writes no `profile.json`, it uses the stage
times of `timings.json`, its own wall clock and, on Linux, the peak resident memory it polls from
`/proc` for the engine and its workers (`--poll-ms`, 100 ms by default). Directories are labelled
by their base name. `--self-test` checks its arithmetic and parsing.

Numbers from a shared or busy machine are noisy: compare medians of several runs, read CPU time
next to wall time, and keep the thread count, the engine build (release) and the machine the same
for the runs being compared.

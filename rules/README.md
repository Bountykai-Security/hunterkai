# Misuse rules

Local misuse rules find dangerous patterns that need no data flow: a weak hash, TLS verification
turned off, a hard-coded secret, a risky GitHub Actions workflow. A finding means **misuse
present**; it never claims the code is exploitable. Taint (source-to-sink) knowledge lives in
`specs/`, not here.

The engine (`crates/hunterkai-misuse`) is a generic executor. Every library, framework and
file-format detail is data in these files, embedded at build time:

| Path | Holds |
|---|---|
| `misuse/common.yaml` | shared path sets (`non-production`, `build-tools`, `fixture-modules`, `test-helper-modules`, `command-modules`, `function-modules`, `sample-data`, settings modules), name patterns and the classes of test data |
| `misuse/tokens.yaml` | the calls that decode and verify tokens, and the names that tell where a token comes from, for `token_use`, `token_from` and `file_verifies` |
| `misuse/settings.yaml` | how code reads its configuration, and the words for development and production environments, for the `switched` contexts, and how settings for development show, for `development` |
| `misuse/fallbacks.yaml` | texts that take the place of a secret nobody has set: the names, calls and libraries of `published_fallback`, and its two rules |
| `misuse/python/*.yaml`, `misuse/js/*.yaml` | code rules per language family |
| `secrets.yaml` | known credential formats, name-based secrets, secret-value filters, config formats |
| `workflows.yaml` | GitHub Actions rules and the untrusted workflow expressions |
| `fix-notes/<id>.md` | the fix note each rule points to (shared with the flow rules) |

## Principles

- **Generic only.** Never name or tune for an application or repository. Library knowledge is
  allowed only when it holds for every project that uses the library.
- **Precision first.** Each rule must be defensible as "misuse present". Add context filters
  against noise, and describe every filter in plain words under `filters:`.
- **Tested.** Every rule carries `must_match` and `must_not_match` snippets, and
  `must_match_plausible` snippets when it has `plausible` contexts or `development`; the self-test runs them all
  (`cargo test -p hunterkai-misuse`). A snippet must parse cleanly, so a broken snippet can never
  pass by accident.
- **Secrets stay masked.** Rules that report a secret mark it (`secret`), and the engine masks it
  everywhere. Test tokens in these files are written with YAML escapes (`\x5f` is `_`) so the
  files never contain a string a secret scanner would report.

## File shape

```yaml
version: 1
description: What the file covers.
family: python            # default family of code rules (python or js)
path_parts: { name: 'glob piece' }  # written `<name>` in the globs of path sets
path_sets: { name: [globs] }        # referenced from `files:` as "@name"
regexes: { name: 'regex' }          # referenced from any regex field as "@name"
rules: [ ... ]
```

Shared definitions (path sets, named regexes, `secret_values`, `tables`, `config_formats`,
`configuration`, `development_settings`, `seed_programs`, `test_data`, `tokens`, `untrusted_expressions`, `trusted_guards`) live in one namespace across all files; defining a
name twice is an error. Names are compared after normalisation to lower-case `snake_case` words, so `apiKey`,
`API_KEY` and `api-key` all read `api_key`.

`secret_values` (in `secrets.yaml`) holds the filters every secret rule shares: `placeholders`,
`documentation_markers` (known-format rules only), the `generic` filters of name-based rules,
`mode_words` (flags and other words that name a mode, such as `true` and `no-auth`: name-based
rules skip them, also where a credential name is compared with one), and `documented_examples`: example credentials a vendor publishes in its own documentation. Each has
a `body` (the example's random part without its example suffix; at least 12 characters, 8 of
them distinct, written as escapes), `names` (a regex over the normalised name: the vendor's own
credential names) and a `note`. A value holding a body under one of those names is skipped by
every rule; under any other name it is a secret someone chose, and is reported. An entry without
`names` is skipped under any name and in text. At most 64 entries.

The `generic` filters judge a value that was found by its name alone. They skip one that is too
short, too long or made of too few different characters, a reference or label, the entry's own
name (`API_KEY = "API_KEY"`), and a dotted key of lower-case words that ends in that name
(`repeatedPassphrase: "form.sign-up.repeated-passphrase"`).

`unspaced_scripts` names the scripts that are written without spaces between words, as the Unicode
Standard calls them (`Han`, `Thai`). A sentence is told from a secret by its spaces, and in these
scripts it has none, so the tests called `unspaced` read such a value by its letters: as `text`, or
as `undecided` when it holds something that could be a password as well. Somebody can choose a
sentence as a password, so the shipped rules hold both at Plausible and leave none out.

A `placeholders` pattern may hold a group named `default`, for a form that gives a value to use when
the place stays empty (`{env:NAME:default}`). That value is judged like any other, so one that looks
like a credential is reported.

`examples` (in `secret_values`) holds the texts that guides and templates put where somebody is meant
to put a secret (`change-me`, `your-secret-key`). They are no secret under the name of what a service
hands out, since no service hands out such a text. An application signs with whatever stands there,
so each group gives, besides the `values`, the `names` (a list of name tests) under which the text is
reported all the same, and a `note` that the finding begins with. With a `cause`
(`assumed-safe-use`) the finding is held at Plausible: the name does not say who makes the secret up.
`not_in` lists path sets of templates: such a text belongs there. The first group that holds a value
under its name decides. A comparison with such a text asks whether somebody replaced it, and is never
reported, so a login that compares the password with one is missed.

An entry whose own name is that of a secret is judged with the names of the objects around it, as if
somebody had written it flat: the `password` of `smtp` is judged as `smtp_password`, and the `secret`
of `access` in `jwt` as `jwt_access_secret`. Names that say only where an entry counts (`settings`,
`env`, `production`) are left out, and one with dots stands for several objects (`[mail.admin]`). The
finding is certain when the whole name says so, or that of the nearest object. What holds one secret
of the program (`auth_secret`) holds its others as well. Without such an object, the word before the
kind of secret can say who has it: an account that the program makes, or its framework
(`first_admin_password`, `flask_secret`). There is no finding when the entry itself or the nearest
object has the name of a service; when only an object further out has one (`admin` in `mail`), the
finding is Plausible. A text that asks for a login (`your-password`) is Plausible too in an object
that names nothing but an account (`user`), which may be one that somebody has elsewhere. The name of
an environment variable is taken as it is, and so is every other key in capitals with an underscore.

Two things are not seen here. An entry that is called only `key` has no name of a secret, so
`encryption.key` and `jwt.key` give no finding, unless the format of the value is known. And only
objects, sections and keys count as names around an entry, not a class, the object of an attribute or a
subscript, or a called function: the password of a mail server in `class SmtpSettings`, in
`config["smtp"]["password"]` and in `SmtpSender(password=...)` is reported, though the text opens
nothing there.

`example_places` (in `secret_values`) says where such a text is in its place, though a program may
read it there: the `files` it lists, the files for development and for tests that the engine knows by
their names (but not `production.local.yaml`), documents and settings of an editor, and every object or
class whose normalised name the regex `names` matches. The words `local`, `test` and `ci` alone are none
of these names: `auth.local` holds the accounts that a program keeps itself. There the finding is held
at Plausible with the `cause`, and begins with the `note`, also when a file of the project starts the
program with these settings; only for a generated value the engine asks that. `holders` is a regex over
the names of objects that say nothing about their entries (`app`, `stringData`).

`remarks` (in the `entry` of a rule for configuration files) holds what makes a finding worse: each
gives tests on the `key` as it is written or on its normalised `name`, and a `note`. The note of the
first one that holds comes before the rule's message, when the finding is not held at Plausible.

`tables` (in `secrets.yaml`) holds the names that help to tell a table of texts that people read, or
of checksums, from a table of settings: `language` (what a language tag looks like, a glob for a
part of a file name, a folder or a key), `catalogues` (names of what holds texts, `labels`, which
such a tag may end: `messages_de` is in a language, `users_by_id` is not), `field_texts` (names of
objects with a text for each field, `placeholders`), `checksums` and `secrets` (names of the table and of its
entries), `companions` (settings that stand beside a password, such as a user name and a host) and
`keys` (names of the keys that sign and encrypt, which are never taken for a checksum). All but the
first are regexes over normalised names. The values of the table decide; the predicate `table` says
how.

A path part is a piece of a glob that path sets share, such as a list of language tags. It is
defined once like the other shared definitions, holds no other part, and stands for its text where
a glob of a path set writes `<name>`. An alternative of a glob may be empty (`*{,.min}.js`).

## Rule fields

| Field | Meaning |
|---|---|
| `id` | `py.*`, `js.*`, `gha.*`, `config.*`, `secret.*` or `env.*`, lower case |
| `kind` | `code` (default), `text`, `config` or `workflow` |
| `class` | a `VulnClass` id such as `weak-crypto` or `hardcoded-secret` |
| `title`, `message` | engine-written text; never repository text |
| `fix_note` | id of `fix-notes/<id>.md` |
| `held_for_review` | `true` holds the rule for review: its findings are at most Plausible, and reports name the rule. Of the rules HunterKai ships, these are the ones whose findings AI assistants called false alarms more often than real in our own trials (default `false`; a flow rule carries the same mark in a `flow_rules` row of its spec pack, where it can also be held for findings that pass through several functions, `through-functions`; a misuse rule has no such findings, so its file does not load with that value) |
| `filters` | the rule's context filters in plain words (documentation) |
| `scope` | `production` (default: skip the `non-production` path set) or `any` |
| `files` | `include` / `exclude` globs or `@set` references; `exclude` also holds for files on a non-production path that production code imports, which the engine checks again with the production rules |
| `tests` | `must_match` (reported as misuse present), `must_match_plausible` (reported, held at Plausible), `must_not_match` (not reported); each snippet is code, or `{path, code, message}` with its own path or a text the finding's message must hold; optional default `path` |

### Code rules

`query` is a tree-sitter query compiled for every grammar of the family (`queries` adds
patterns for some grammars only). Only `#eq?`, `#not-eq?`, `#match?`, `#not-match?` and
`#any-of?` are evaluated. The `report` capture (default `@report`) is the finding's span.
Identical patterns in different rules are compiled once and shared.

`project_use:` names a use that gives a match its meaning and may stand in any file: `text` is a
regular expression over the source files of the rule's language family, and `when` lists
predicates that pick the matches that need the use (without it, every match does). Such a match
is reported only when some file of the scan shows the use. It is also reported when source of
the application was not read (too large, unreadable, excluded by the user, a submodule, a failed
check), since the use may stand there. Installed, generated, minified and Git-ignored files are
not the application's source and do not count.

`where:` predicates must all hold; a match is dropped when any `unless:` predicate holds, and
then when any `requires:` requirement does not hold. Requirements (`security_use` and
`other_use`) stand only in `requires:`, and `requires:` holds only requirements.

`plausible:` is checked last, for a match the rule reports. Each entry has `when` (one
predicate), `cause` and `note`; the first entry whose predicate holds keeps the finding at
**Plausible**, outside the default list, instead of misuse present. Its `note`, a sentence of
engine-written text, comes before the rule's message, and `cause` is the finding's blocking
cause: `configured-setting` (a setting of the application switches the misuse on) or
`assumed-safe-use` (the code points to a harmless use that is assumed, not confirmed). A context
never drops a finding: use it where the code shows something that makes the misuse doubtful, and
`unless:` only where the code proves there is none. A context whose check hits a work bound does
not count.

`same_decision:` names two attributes of one object that a library makes the code change together:
`attribute` has to be switched off before `with` can be. The rule reports both. Where both
statements stand in the same block and set the same object, a variable or a member of one, and
nothing between them binds that object again or leaves the block (`return`, `raise`, `break`,
`continue`, `yield`), they are one finding, at `with`, and `note` (a sentence holding `{line}`) adds
the line of the other one to its message. Each of them alone keeps its finding.

`development:` is for a rule that finds a weakness only where the application serves others, such
as debug mode or a published key. A match that every predicate of its `when` picks (without it,
every match) is held at Plausible, with the cause `assumed-safe-use`, when it lies in settings for
development. All such rules share one decision; see
[Settings for development](#settings-for-development).

With `refused_at_start`, a list of functions that end a program, the rule also asks of every match
whether the module refuses to start with it. The module compares the captured string, or the
constant that holds it, with `==` in an `if` statement of its own, outside any function, and ends
the program there: the branch ends with a `raise` or a call of one of these functions. With every
setting left alone, and in production, the module has to come to that comparison, so a check that
asks for `STAGE == "production"` does not count when nobody sets `STAGE`. The comparison has to be
about the one setting that has the string as its default. When there is a second setting with the same
default, a function that reads the constant, or another file that does more than refuse it, the check
does not hold the finding.

The same list serves the question whether the module knows the string only to refuse it. The string
is bound to a constant of the module that its name calls published, known, a default or bad, and
every use of the constant compares it (`==`, `!=`, `in`, `not in`) with a value that the program was
given. For that value the code then raises an error or ends the program, and does nothing else: what
the error is made of holds no call, apart from one that translates or fills in a text, and a name
may be given a text only when nothing else reads it. Calling a function of the module, or a method of
the same class, that does nothing but refuse counts as the refusal. After a warning alone the program
goes on with the value, and so it does behind a check that somebody has to ask for: only a condition
that says where the code runs and holds in production (`not settings.debug`) or that asks about the
same value may stand before the comparison or around it, and every part of it has to be one of these.
A branch that leaves the function before the check (`if not strict: return`) is read like a condition
around it, unless the program ends there as well. A check that no code calls, or only under a
condition, is not told from one that always runs, and neither is one that never comes to refuse the
string because of another question about the value (`if len(given) < 20: return`) or because debugging
is on when nobody sets it. A text is no value that the program was given, nor is what another module
holds, unless its name says that it reads settings or a request (`os.environ`, `settings.PASSWORD`).

An error refuses nothing when the module can catch it: its class is named in an `except` clause or for
a handler, or a `try` statement stands around a call of the function that raises it. An error of Python
itself, such as `ValueError`, says less by its name, because other code raises it too. For one of these
an `except` clause counts only when the function is called there, or when the module can run it without
naming it: it is handed on as a value, runs later than it is called, or is asked for by a text
(`getattr`). A `try` statement catches nothing in this sense when each of its clauses only writes and
then ends the program or raises again. Nor does an error refuse anything when it carries headers, a
response or a status other than one from 400 to 599. Errors that another file catches are not seen.

A collection of such constants, also a dictionary that has them as values or keys, and the variable of
a loop over one have to be used in the same way. So does every other file of the project that reads
the constant or the collection. It has to import the name as it is (`from shop.settings import
SAMPLE_PASSWORD`) and do nothing else with it. When a file reads it through the module
(`settings.SAMPLE_PASSWORD`), gives it another name, hands it on or only imports it, the refusal does
not hold the finding. Nor does one that the question does not follow: problems that a list gathers
before the error, `any`, `all`, `assert`, and a function that returns the comparison.

A predicate is a map with one key:

| Predicate | Holds when |
|---|---|
| `path` | the capture resolves through imports and simple aliases to an API path matching a pattern (`hashlib.{md5,sha1}`, `**.set_cookie`); `imported: true` ignores unbound names |
| `arg` | a keyword argument, options-object field (`name`, dotted to descend) or positional argument (`pos`) is `absent: true` or passes a `value` test; with both `pos` and `name`, a field of the options object at that position, absent when the object is (`res.cookie(name, value)`), unknown when the argument is not a literal object |
| `value` | the capture passes a value test |
| `name` | the capture's own name matches |
| `context` | a name the value is bound to (assignment target, key, keyword, returning function) matches. With `call_sites: true`, when the value is returned from a function and no name around it matches either regex, the names the function's results are bound to at its plain calls in the unit decide, one call level deep (at most 64 occurrences of its name; past that the check answers no and the rule writes a capped row) |
| `within` | the name of any binding around the value matches (`examples=[{...}]`) |
| `scope` | the enclosing function or class name matches, or `module_level` holds |
| `file_imports`, `file_calls`, `file_text` | the file imports, calls or contains something |
| `function_calls` | some call in the smallest function around the report, functions nested in it included, resolves to an API path matching `is` and passes every test of `args` (each written like `arg`, without `capture`); outside functions the whole file counts |
| `definition_uses` | (Python) the definition the report configures uses a variable or attribute that resolves to an API path matching a pattern (`**.request.user`). For a report in a decorator that definition is the decorated function or class, with its other decorators and its bases, and for a method the whole class. For a call it is every function or class of the file that the call's arguments name (`csrf_exempt(pay)`, `csrf_exempt(PayView.as_view())`) or that is decorated through such a name (`@api.route(...)` for `exempt(api)`), and the calls the report is an argument of |
| `definition_in_file` | (Python) with `true`: the file holds a definition the report configures, as `definition_uses` finds them: the one it decorates, or one that the call's arguments name or that is decorated through such a name. An imported view or blueprint is in another file |
| `guarded_by` | something the code asks before it runs the report, inside its function, came out true there and passes a value test (`{ text: ... }`). It stands in the condition of an `if` or a conditional expression one of whose branches holds the report, before the report in `&&`, `\|\|`, `??`, `and` or `or`, or in an earlier `if` whose branch leaves (`if (!known(origin)) return;`). A condition is taken apart, without its parentheses: `!` and `not` turn the answer around, and so does a comparison with `false` or with what a search gives that found nothing (`sites.indexOf(origin) === -1`, `sites.find(...) === undefined`); every operand of `&&`, `\|\|`, `??`, `and` and `or` counts. An inequality that came out true says only what a value is not and is left out, and so is a conditional expression; an inequality that came out false is tested as it is written. So `if (!blocked.includes(origin))` is no test that `blocked` holds the origin |
| `secret` | the string literal is a secret (not a placeholder); the finding carries it masked. `placeholders: false` skips the placeholder filters, `generic: true` adds the name-based filters, and `compared: <capture>` names a capture present only when the value is compared with the name (`password === "..."`): such a value skips the `generic` filters, whatever its shape, but not the placeholders (a comparison with `"${API_KEY}"` rejects an unconfigured value) nor the `mode_words` (`requirePassword === "true"`) |
| `redos` | the regex literal nests an unbounded quantifier inside another; a pattern longer than 4096 characters is not analysed, and the rule writes a capped row |
| `truncated` | the value is cut short by a slice or by one of `methods` on every path that uses it: after method calls on it, after `conversions` (API paths of calls that take it as an argument and pass it on, such as `Array.from`), and through locals of the same function it is bound to, every occurrence of which must be cut |
| `hashed` | the captured hashing call hashes only harmless constants (`constant: true`), or only those and names matching `matches` with at least one such name (`md5(nonce.encode())`); the inputs are its arguments and those of the `updates` methods (which add input or return the hash object) called on it, and the digest must be taken by one of the `digests` methods in the same expression or through a local of the same function whose every use adds input or takes the digest (any other method on the hash object means it does not hold). A constant string is harmless when the shared generic secret-value filters reject it (too short, a sentence, a setting name, a path) or it passes the `labels` test (`{matches, not_matches}` on the raw value) |
| `enum_entry` | the captured `key: value` entry sits in an object or dict literal that is an enumeration: at least two other entries, each a plain string spelling its own key (case and separators ignored) |
| `table` | the captured string literal stands in a table (an object, a dict, a list, or the constants of a module or class) that `holds` one of: `texts` (the literal reads as words in any script, no setting stands within four entries of it, the entries around it are texts and hardly a setting, and a language tag names the file, the variable or a key around it; a plain word, without a letter outside ASCII or the end of a caption, also needs thirty entries or more), `likely-texts` (the same with less to go by: only a folder has the letters of a language, the entries are constants of a module or a class, the value holds a run of letters that is no usual word, or one of the `companions` stands beside it), `checksums` (every value of its own object is a digest of one length, at most one in five of the keys names a secret, and a name around it says that they are checksums; an entry called one of `keys` is none), `likely-checksums` (thirty or more of them without such a name) and `commands` (the entry and two others of its own object are called like `commands` of a shell, `pwd` beside `mkdir` and `df`, and two more for each entry called like one of the `companions`; its value is one or more words in small letters). An entry with two `companions` beside it (a user and a host), or in one of three objects with the same keys that no language names (records of people), stands in no table of texts. Neither does one in an object of a list where a language seems to name the file (`hr.json`), and in no list is an entry one of `texts`, but the end of a caption, or a script without capitals, makes it one of `likely-texts` there. Captions of one word are often plain ASCII, so a value with letters outside ASCII is among `likely-texts` when nothing in the table reads as a setting, or when four captions or more make up most of its own object. So is a value that reads as words in an object of any size that one of the `catalogues` or `field_texts` names (`LABELS = {...}`) and that holds texts and capitalised words only, whatever the rest of the file holds, and in a configuration file that one of the `catalogues` names (`messages.properties`) and that holds nothing else. `settings` is the opposite of a table of texts: two of the `companions` stand beside the entry, or a number, a flag or an address. A form has the last three as well, so beside a value with letters outside ASCII they count under the name of one of the `companions` only (`port`). One word in an object of a list is one of `settings` too, whatever its letters, unless the table shows a text (the records of people). A table with more than 100,000 entries is not judged and writes a capped row |
| `unspaced` | the captured string literal holds letters of one of the `unspaced_scripts` and `reads_as` one of: `text` (six such letters or more, or more of them than words, signs and numbers of another kind), `undecided` (such a value with something in it that could be a password: a number of five digits or more, one of three or more at either end, also with ASCII punctuation around it, letters and digits side by side in a part of eight characters or more, or a sign with a letter and a digit; and one with fewer such letters than other things) and `generated` (eight characters of ASCII or more with one or two letters of any alphabet but the Latin one inside, which hold letters, digits and a sign, or have a part that alternates between letters and digits, has capitals all over it or hardly a vowel). A label of fewer than six letters before a part that looks generated, and a word with a number and a sign behind it, also with a hyphen, a dot or a stroke between them, read as none of them, and are judged like any other value |
| `labels_name` | the captured string literal only repeats a part of the name in the capture `name` (`COMMENT_TOKEN = "comment"`), that name is a plain variable (no member of a class, entry of an object or argument), and nothing in the file compares it with a value: by an operator, as a case of a `switch`, as the key of an object, or in a call of a function whose last name matches `compares`, also inside a text that is built with it, a list, an object or a conversion (`NAME.encode()`, `Buffer.from(NAME)`). A value that is returned, or given to a member, counts as compared, and so does every name past the bound of 10,000 places in one file, which writes a capped row |
| `only_reads` | the value is used only to read some of `fields` (`v.iat`, `v["exp"]`, `const { iat } = v`) or tested for presence to choose between values (the condition of a conditional expression, the left operand of `&&`), directly or through a local of the same function; a read or test that decides which statements run (the condition of an `if`, loop, `switch` or `assert`, or a conditional or logical expression standing as a statement, also through a local it is bound to) does not count |
| `security_use` | (a requirement) a security use of the captured hashing call's digest is seen, or the digest can reach code the check cannot see. Evidence: a hashed input whose normalised name, or a name in a value bound to a local it reads (up to four bindings back), matches `inputs`, names being variables, members and keys (`form["password"]`, `form.get("password")`); a destination matching `destinations` (the local, attribute, key or keyword the digest is stored under, the key given to a call as the string before it or written in the text right before it (`"&sign=" + digest`), the innermost named function around the hashing call, the function the digest is passed to, the function returning it); a call matching `compares` or `keys` (by API path or callee text) that takes the digest; an equality or membership test (`==`, `!=`, `===`, `!==`, `in`, `not in`) against a value whose name, or for a call its callee's name or the key it looks up first, matches `destinations` or `inputs` (`digest == user.password`, `digest == user.get("password")`). The digest is followed up its expression, through locals of its function (declared with it, or declared first and assigned later, also by a closure), through the elements of a loop or a comprehension, through any call that takes it (`conversions` pass it on unchanged; any other call's result is a value computed from it), into a function written as an argument of a method called on it (`bytes.forEach((b) => { hex += b.toString(16); })`), out of a function written as an argument of one of the `maps` methods into that call's result (`names.map((n) => digestOf(n))`), and out of a function or a method to its calls in the unit, three levels and 64 call sites. It holds when the digest itself leaves for unseen code: a module-level binding, an assignment to a name that may live outside the function, a CommonJS export, or the return of a decorated function, a default export, a function of a classic script, a method of an object literal or of a class with a base class, or a function never called in the unit or referred to there other than by a call (a string that spells its name counts). A function that other files can call as well (an exported JavaScript function, a Python function at module level, a method) and whose calls in its own file are no evidence leaves the answer to the whole scan: the finding stands when any other source, template or configuration file outside the test scope holds the function's name as a word, or when source could not be read. A function that gives one of its own parameters to such a function as it is, itself or through the variables it sets from it (`return digest_of(entered) == stored`), counts like it: what its calls in the file are given is read for credentials, another file may name it, and one whose callers the check cannot see is evidence. That is asked only where the digest could serve security for some input, not where it goes into a path or an address (a text that spells a slash beside it, a call matching `joins`) or is the key of a counter or a cache. A test against any other value (`digest == previous`), a condition or a terminal call argument is no evidence. Nor are two of the kinds above, a hashed input whose name matches both `inputs` and `own_secrets` (the application's own secret, which salts any digest) and the name of the function around the hashing call, where every use of the digest is seen and each one is a key of a counter or a cache: the first argument of a call, or the one named `key`, or the element asked for, of something with a name that matches `counters` (`RateLimiter.take(digest)`, `cache.get(key=digest)`, `cache[digest]`, `digest in cache`) |
| `comes_to` | (only in `where`, last in its `all`) the captured value of an option is no literal, and turns the option off when nobody sets anything or when a setting says so; see [Settings](#settings) |
| `switched` | (a context, only in `plausible`) the code reaches the match only when a setting that somebody has to choose selects it; see [Settings](#settings) |
| `token_use` | the decoded token is verified before its claims are used, or not; see [Tokens](#tokens) |
| `token_from` | the token comes from a call of the file that signs it, the answer of an identity provider, a sign-in callback or the application's session, or is a parameter that nothing fills from outside; see [Tokens](#tokens) |
| `file_verifies` | some call in the file verifies a token of this library |
| `object_verifies` | the token that the match decodes is kept in a field of its object (or stored in one by the same function), and the class, or one of the file that extends it or that it extends, verifies that field with this library |
| `function_verifies` | the function around the match calls something that verifies a token of this library, whether or not that call proves anything |
| `published_fallback` | (only at the top level of `where`) the captured text, or the text in the constant of the file that the capture names, takes the place of a secret of the environment that nobody has set; see [Published fallbacks](#published-fallbacks) |
| `request_nonce` | the value is only the nonce of a signed request that is no sign-in: an entry named so next to the time and to the signature or key id, directly or through a local whose every other use is being signed or hashed into something that does not have the name of a secret |
| `other_use` | (a requirement) the value has a use other than to be recognised again. Without one, it is bound once to a local of a function (through method calls, text building and `conversions`, a regex over the names of functions), every occurrence of the local stores it in a field of one holder or compares it with one, and every occurrence of the holder does the same or writes a literal to a field (`latest.current = null`). A holder is a local of a function that one of the `holders` makes (API paths, `react.useRef`). A field of `this` or `self` is none, because the object may be sent, stored or shown as a whole |
| `labels_class` | the captured string literal, letters and digits only, is a word of the name of the class that the capture `key` holds, the key of its entry in a Python dictionary (`{Ed25519PrivateKey: "Ed25519"}`). The name of the class ends in `Key`; one in capitals with underscores is a constant, not a class |
| `stays_a_name` | the captured string literal matches `form` and is one of two things in Python code. A plain variable (the capture `name`) holds it, and every use of the variable leaves it a name: the file does not compare it (`compares`, a regex over the names of functions that do) and hands it to no function but those of `takes`, to no text and to no entry. Or it is an entry of a dictionary whose values all match `form`, which a member of a class holds, or a plain variable that is used in the same way |
| `picks_a_kind` | the captured string literal is a word of up to nine letters in lower case that a Python call gives a named argument, and another call of the same function in the file, as written, gives that argument another such word (`Colour(syntax_token="comment")`, `Colour(syntax_token="string")`). No call of the function may have an argument for a user, a host or a region (`companions` of `tables`), an address or arguments that a list or a dictionary holds |
| `certificate_read` | (a context) the TLS connections that the report opens without a certificate check only serve to read the certificate of the other side, as far as the function around it shows. The report belongs to a context that the function makes with one of `contexts` (API paths) and keeps in one local and nowhere else, every occurrence of which sets a field, calls one of `prepares` or opens a connection with one of `opens`; or it stands in the options of a call of `connects` (API paths), which show every entry and have none that takes what arrives (`receives`). Every use of the connection asks for the certificate (`reads`), tells something about the connection (`facts`), sets it up (`settles`; those of `calls` call the function after their first argument), closes it (`closes`; one of `sends` with nothing to send) or hands one of `events` to a function (`listeners`) that does not take the connection as `this`; a function the file does not show may take only the events after which nothing can be sent (`endings`), and is no argument of `calls`. At least one certificate that is asked for has to be used, and the function must not say anywhere which certificate to trust, with an option, argument or field of `trusts` that is no switch (`verify=True`) or a call of one of `stores`: it may be the one just read. All but the paths are regexes over normalised names |
| `local_target` | (a context) the options that the report is an entry of are the first argument of one of `calls` (API paths of the calls that connect where these options say) and name one of `hosts` (the computer the code runs on) as the host in every option matching `fields`, as a string literal or a module constant. A spread, a method or an option matching `elsewhere` (it can lead the connection to another place) answers no, and so do options around the report's own ones and those that another function is given first (`Object.assign({ host: "localhost" }, options)`) |
| `any`, `all`, `not` | combinators |

Name tests take `matches`, `not_matches` and `matches_first`. Names are normalised to
`snake_case` words first. A name qualifies when it matches `matches` and not `not_matches`, or
when it matches `matches_first` and the rest of the name, with those parts taken out, does not
match `not_matches` (`card_number` qualifies though `number` alone only counts;
`card_number_length` does not).

Value tests: `equals` (a literal; minified `!0`/`!1` count), `none`, `string` (decoded plain
string literal matches), `text` (source text matches), `list_has`, `list_lacks`, `path`, `kind`
(grammar node kinds), `empty_function`, `words` (a plain string literal of words separated by
single spaces: each word matches `word`, the number of words is one of `counts`, and
`distinct: [d, n]` asks for at least `d` distinct words of every `n`, rounded up).

Module constants: the literal tests (`equals`, `none`, `string`, `text`, `list_has`,
`list_lacks`, `words`) and `secret` read a name as the literal it stands for when the name is bound
exactly once in the unit, by a module-level statement, to a literal or a list of literals (a
JavaScript `const` at the top of the module, exported or not; a Python module-level assignment),
and every other occurrence of the name in the unit is a read. A parameter, local, loop variable,
augmented assignment, `global` or `del` statement, import, or any binding form the check does not
know leaves the name unresolved. A list can change in place, so a name bound to a list is left
unresolved when any occurrence is the object of a member access or a subscript (`NAME.pop()`,
`NAME[1] = x`, `NAME[0]`). The finding stays where the name is used; a `secret` found this way
is masked where the constant is bound. `path`, `kind` and `empty_function` always read the
expression itself.

`function_calls`, `definition_uses`, `definition_in_file`, `guarded_by` and `certificate_read`
answer "no" when a work bound is hit, and the rule writes a capped ledger row.

`truncated`, `hashed` and `only_reads` follow a value through the locals of its own function
(`const` / `let` / `var` declarations in JavaScript, assignments that stand as statements in
Python; never a JavaScript assignment to a name that may live outside the function, nor a
chained `a = b = ...`). They answer "no" for a use they cannot judge and when a work bound is
hit; a bound also writes a capped ledger row for the rule. `security_use` shares their index
and budget, but a work bound makes it hold: the match is kept, and the rule writes a capped row
saying so. Each unit's names are indexed once and all these checks in a unit share one work
budget.

### Published fallbacks

`published_fallback` asks three things about a text such as the one in
`process.env.JWT_SECRET || "secret"`. An empty text is none.

1. **The form.** The text stands behind `||`, `??` or `or`, in the other branch of a conditional
   expression, as a default in a pattern that takes the environment apart, as the default that a
   function of `readers` is given beside the setting's name, as the default of a field in a class
   that extends one of `settings_classes` (also inside a call of `field_calls`) or in a schema that
   is handed over with the environment or given to one of `schema_calls`, or in an assignment that
   runs when the setting is missing. One of `conversions` may hand it on (`Buffer.from("...")`,
   `"...".encode()`).
2. **What it opens.** A key: a call of `key_calls` takes the value as its key, whatever the setting
   is called, the name of the setting matches `own_keys`, or the value is given to a name that
   matches `key_holders` or `key_targets`. A call of `key_calls` takes a key at the position `at`
   among its arguments, or as the argument or entry there that matches `key_arguments`; one of
   `key_option_calls` takes it as an entry of its options that matches `key_options`. What such a
   call is given anywhere else is no key: the content of a token, or the credential of another
   service deeper in the options. The application itself: the name matches `own_access`, or the
   value is compared with one the code does not hold, or a call of `access_calls` takes it. Both
   count with every text. Any other name that matches `names` counts only with a value that reads as
   generated: letters and digits that take turns, or `generated`, without one of `words`. Settings
   that match `public` never count, a text that matches `public_texts` (a public key) does not, and
   neither does a value that is only written into messages (`log_calls`). The value is followed
   through the variable it is given to and one more (`const key = Buffer.from(secret)`); past them
   the names say what it opens.

   An entry that matches `connection` or `address` beside a password may say that it opens another
   service. Only the object that holds the password itself is asked, not the sections beside it. An
   entry whose own name matches `own_access` counts beside an address (`{ port, adminPassword }`),
   and is held at Plausible beside a database. Where only the setting has such a name (`{ host,
   password: process.env.ADMIN_PASSWORD || "..." }`), the finding is held beside an address, and
   there is none beside a database or in the arguments of a call that is given the address too, also
   when that call only takes the connection beside the account it makes. The names of `unclear_keys`
   are those of a key and of something else, some of them only where the text of the file matches
   `doubted_by` (an `APP_SECRET` beside an `APP_ID`): the finding is held unless a call takes the
   value as a key, the variable or entry has the name of one, or the text of the file matches
   `shown_by`; there is none when the value goes to an entry of `key_labels`, because it is then
   what the key or the cookie is called.
3. **What stands against it.** The finding is held at Plausible when a condition on the environment
   keeps the code away from the text in production; when an error, an assertion or a call of `exits`
   is reached in production with the setting missing, because of a test that is about it; when the
   variable takes the value of a call there that is not made of the text itself (`key =
   key.padEnd(32, "0")` is); when a function that a check of the schema is given (`schema_checks`)
   refuses the text, or cannot be read; when a made-up text stands in a file, class or entry named
   for development; and when a condition that does not ask for the setting chooses the text.

   The tests of such a check are read with the text itself: what it is equal to, starts or ends
   with, holds, how long it is, whether a list of texts has it, and whether the list that a loop, a
   comprehension or a method such as `filter` looks up in the environment has the setting. They are
   followed into a function of the file that is given the value, into a validator that a decorator
   names the setting for, and through one variable that keeps what was found (`problems.push(...)`,
   then `if (problems.length) throw`). A setting of `in_production` has exactly that value there.

   A check counts only where it runs: at the top of the file, in the function that reads the
   setting, in the constructor or a method below one of `validators` of the class that does, or in a
   function that is called from there. A call of a function of the file ends the program like a call
   of `exits` when that function always ends with an error or such a call (`function fail(text) {
   console.error(text); process.exit(1); }`). When nothing in the file calls the function with the
   check, and another file can, the finding is held and says so. An error that a `try` statement,
   `suppress` or the `catch` of a promise takes counts only when the handler ends the program
   itself. A check in another handler, one that can never fire (`if (!secret) throw` behind a
   fallback that is not empty, or one that asks for another text) and a warning change nothing.

   A word of `unclear_places` such as `local` in the name of a file speaks of development only
   beside a word for settings (`local_settings.py`, `config/local.js`), and in the name of an entry
   or class only beside another one that is named for an environment.

The finding names the setting, never the text. The findings of one setting in a file are one, which
says where the other places are, and a text that another rule reports as a secret keeps one finding.

What it does not see:

- A check in another file, and a constant that another file holds, are not seen.
- A key that a framework takes under an attribute or argument this rule has no name for
  (`app.secret_key`, `app.keys`, the `secret_key` of a session middleware), or that a function gives
  back, is missed when the name of the setting does not say that it is a key.
- A value that is compared inside a longer text (`` `Bearer ${token}` ``) does not count as compared.
- A check of another object's field holds the finding too when the field has the name of the value.
- A check that can never fire because an `if` statement before it wrote the text into the variable
  holds the finding as well, unlike one behind `||`.
- Behind a function, a field or a `switch`, a test of a setting of `in_production` for another word
  (`NODE_ENV === "live"`) counts as one for production.
- Another name for the environment in JavaScript (`const env = process.env`) and a constant inside a
  function are not followed.

### Settings

`switched` reads the conditions around the match: the branches it stands in, `&&` and `||` before
it, and earlier `if` statements of its blocks that leave. Each condition is evaluated twice over
literals, operators, conversions and the settings it reads: once with every setting left alone,
once for a production deployment. The match is switched when one condition keeps the code away
from it both times, so a default that is insecure is never switched (`if (!options.verify)`,
`NODE_ENV !== "production"`, `getenv("VERIFY", "0") != "1"`). A setting nobody set is
`undefined` or `None`; one with a visible default is that default: a reader's second argument, a
parameter's default, a field its constructor fills, a declared command-line option. A function,
property or getter of the file is what its body returns. A value that
must be set somewhere this file does not show (a Python attribute, an imported name) counts as a
choice, unless the condition holds whatever is chosen (`mode != "strict" or mode != "full"`): it
is tried with the literals of the condition and the plain values. Anything the evaluation does not
know leaves the finding misuse present.

A default may stand in another file of the scan. The files that give the application its
environment answer too (`.env`, `.env.example`, `docker-compose.yml`, the `ENV` of the last stage of
a `Dockerfile`, `[env]` in `fly.toml`), and so does code that sets a variable
(`os.environ["TLS_MODE"] = "none"`), for the settings that are read from it by name: a value there
that switches the context off keeps the finding misuse present.
So does any variable with the word that a mode is compared with, since a class may put a word before
the names of its fields and a Compose file may fill one variable from another. Files for development
and tests, files that Git ignores, and `${NAME}` without a default say nothing. Neither does an
address with such a reference in it, though its mode is written for everybody
(`postgres://web:${DB_PASSWORD}@db/shop?sslmode=no-verify`).

| Field | Meaning |
|---|---|
| `names` | a name test: settings whose name speaks of the option (`allowSelfSigned`, `verify_ssl`). They count whatever object they are read from, except request data and what the other side shows |
| `options` | regex over the names of the option as the match writes it (`verify`) |
| `secure` | literals that keep the option on |
| `secure_paths` | API paths that keep it on (`ssl.create_default_context`) |
| `on_by_default` | true (default): the option is on when the code does not mention it. False: the branch taken otherwise must turn it on |

Two more kinds of setting count. One that says which environment, host or scheme the code runs
with counts when it is compared with a development value (`ENV == "development"`,
`host === "localhost"`), and so do the flags of an environment (`DEBUG`, `isDev`), and a configured
address that is asked whether it begins as one of the computer itself
(`settings.URL.startswith("https://localhost")`; `local_hosts` names them, and every start the code
asks for has to be one). An address that a caller passes does not count there, since
`https://localhost.example.org` begins the same way. The mode of a connection counts
(`connection_modes`) when it is compared with a word that the first regex of `names` takes for one
that gives the option up (`connection.sslmode === "no-verify"`), unless it is a parameter or the
variable of a loop, the file writes that word as a value itself (`?sslmode=no-verify`), or a value
of another file stands in when nobody sets the address
(`parse(process.env.DATABASE_URL ?? DEFAULT_URL)` with an imported `DEFAULT_URL`). An address with
that word which a settings module gives by default is not looked for. Any other configuration value,
and a parameter that callers may leave out, counts only when the branch taken otherwise visibly
keeps the option on, since a setting such as `useTls` decides whether there is a connection to
protect, not whether it is protected. An option of an object that a call of `secure_paths` made in
the same function, before the condition, is on until the branch turns it off
(`context = ssl.create_default_context()`, then
`if os.environ.get("TLS_MODE", "full") == "encrypt":`). There the branch alone shows that the
option is on otherwise, so only a mode of the connection counts: an environment variable, or a field
of a class that takes its fields from the environment, whose name matches `protections`, compared
with a word that gives the check up (`unchecked_modes`, or the first regex of `names`). Its default
has to show in the same file, and to be another word: `settings.TLS_MODE` of another module,
`os.environ["TLS_MODE"]` and a member of an enumeration do not count. Neither does an address that
is set, a switch that turns TLS on, a missing authority or a comparison with `!=`. A call of the
same function there keeps it on only when every object it is handed shows what it holds:
`get(url, **OPTIONS)` does with a literal `OPTIONS`, and does not with an imported one. When such an
object turns the option off, a setting whose name speaks of the option does not count either.

Nobody's setting, whatever its name:

- an argument that every caller passes and that says nothing about the option (`send(url, body)`);
- data from outside: a request, the arguments of a query (`(_, args) => ...`), a message, what a
  function handed to a call receives, and the answer of another machine (`await response.json()`);
- what the other side of a connection shows (`cert.selfSigned`, `error.untrusted`);
- a call that only sounds like a question about the environment (`pattern.test(url)`).

The finding stays misuse present when the file itself switches it on: with a constant or an
insecure default written under the setting's name or passed for the parameter, with something that
a caller passes and that is no setting itself (`load(url, attempt > 0)`, `load(url, req.body.lab)`),
or when the branch taken otherwise holds a finding with the same fix note. A value may go through a
few functions on its way (`(url, relaxed) => load(url, relaxed)`). A value that the code gives only when
somebody asks for it (`if (argv.lab) connect({ insecure: true })`) does not count. When such a
value decides, the message names the setting and the line of the value.

Other files of the scan count too. A setting whose name speaks of the option is looked for under
that name anywhere, any other setting only in modules, classes and objects of settings, a field of
the own object in assignments to such a member and in classes that extend the class, and a
parameter, or an entry of one, in the calls of its function. Such a value makes the finding misuse
present only when more than the name ties it to the setting: the setting is read from the module or
class that the other file is, or from a package that hands on what one of its settings modules
defines (`app/config/tls.py` for `from app.config import settings`); the other file is a module that
`settings_modules` reads (`django.conf.settings`); it sets the environment variable that the setting
is read from; or it calls the function, the class or a class that extends it through an import,
whatever name the import gives it. Where nothing but the name ties the two, the finding stays
Plausible and the note says in which file and line the value stands. A settings module, class or key
named for development (`settings/local.py`, `class DevelopmentConfig`) is left out, and where one is
named for production, only those count, when they are tied to the setting as the others are. A value
inside another finding with the same fix note belongs to that finding. Only code is read, not
`.env`, JSON or YAML files. When a file that mentions the setting could not be read in full, code
that turns the option off is misuse present, a value that `comes_to` holds back stays so, and the
rule writes a capped row.

In the context's `note`, `{setting}` stands for the setting that decides, with the line it is read
on. Its name is shown only when it is short and made of plain name characters.

`comes_to` asks the same about the value of an option that is no literal
(`verify=settings.VERIFY_TLS`). The match holds when the value comes to one of `equals`:

- with every setting left alone (`getenv("VERIFY", "0") == "1"`, `def get(url, verify=False)`):
  misuse present, and the message names the setting that turns the option on, if one shows;
- with every setting left alone, but not in a production deployment
  (`NODE_ENV === "production"`): held at Plausible as a `configured-setting`;
- only when a setting says so (`!config.allowSelfSigned`): held at Plausible too, and misuse
  present when this file or another one gives the setting such a value.

| Field | Meaning |
|---|---|
| `equals` | the literals that turn the option off |
| `names` | as in `switched` |
| `option` | what the message calls the option (`certificate check`) |
| `yes_or_no` | true: the option takes nothing but true and false (default: false) |

A value the evaluation does not know is not reported. A setting whose name does not speak of the
option counts when the code itself makes one of these values out of it (`mode != "relaxed"`), or
when the option takes only yes or no; passed on to another option it may be anything
(`verify=ca_file`). What this file or another one gives a setting counts only when it is given to
that very setting: in a call of the function whose parameter it is, in the object it is read from,
or in a module, class or object that holds settings.

`configuration` (once, in `misuse/settings.yaml`) holds the words this needs: the objects with
environment variables, the objects through which a framework gives out the application's settings
module, by language (`settings_modules`) and as a member of any application object
(`settings_members`, for `app.config`), the packages that read files of the application by their
place (`settings_files`), the functions and methods that read a setting by name, the names of
settings objects, the classes whose fields come from the environment (`settings_bases`, by what a
class extends and never by its own name) with the arguments that give such a field another name
(`other_names`), the files that give the environment (`environment_files`), the names that tell data
from outside (of request data, handlers, listeners, HTTP clients, and of what the other side of a
connection shows), the conversions of the language, and the names and values of development and
production environments, and of the places that hold the settings of one of them only. Regexes there
run over normalised names, except `development_values`, `local_hosts` and `production_values`, which
run over string values.

### Classes of test data

`test_data` (once, in `misuse/common.yaml`) names the classes by which libraries define test data,
each by the API path that its library documents: `cases`, the base classes of test cases;
`case_files`, the globs of the files in which test runners look for them; `factories`, the base
classes of factories, and `factory_methods`, those that take the values of a record; `by_name`, the
rules that know a secret by its name alone. A scan finds the classes of the project that descend
from them and decides about the secrets in them once every file was checked
(`crates/hunterkai-engine/src/test_data.rs`). Add a class only when the documentation of its
library says that it is made for tests.

`settings` lists the modules that are settings for tests by their name (`testing_config.py`,
`config/test.js`, `settings/ci.py`), and a scan asks who uses them: nobody outside the tests; code
that only lists them or imports a module by a name it builds, or a file that starts programs (of a
container, a process manager, a shell); or code that runs with them. A path that code joins from
parts is not read. A secret beside the address of another machine is left out of the question.
`invented_hosts` are the names in a configuration file that are no such address, beside the
`local_hosts` of the settings for development.

### Settings for development

`development_settings` (once, in `misuse/settings.yaml`) holds the words for the one decision that
every rule with `development` shares. A Python file gives signs, and the other files of the scan
have to confirm one of them:

| Sign | Confirmed when |
|---|---|
| the class around the match has a name in `development_places` | a module of the same folder has a class for production, and no code uses this one, a class for development made of it, or the name of its environment |
| the settings module has a name in `modules` | no code uses it, and it has a module for production beside it, or other settings while no file names it |
| another module that speaks of settings has a name in `development_places` (`config/dev.py`) | no code uses it, and it has one for production beside it |
| the only list of `served_hosts` holds nothing but `local_hosts`, and nothing in the file changes it | no code uses the module, and no other file names it and no unit file of systemd runs a command line of a project (`command_lines`), unless there are settings for production beside it |
| the module runs its program with the settings of the tests (`test_runs`) | no code imports the module, and no module of `server_modules` names it. A secret in it counts only while the module imports none of the `remote_clients`: the program may sign in to another machine with it. The list has the common clients only, so a login through any other one is held |
| the folder of the project has a name in `projects` | nothing outside the folder imports or names the module or its server modules, the settings of a test runner (`test_runners`, `test_sections`) aside, and no script puts the name of a server module together (`"$SITE.wsgi"`) |
| the folder of the project has a name in `test_projects` (`testsite/settings.py`) | the same, the settings of a test runner name the module (a file of `test_runners`, or in one of `test_sections`, which other tools share, a section whose name matches), a package that is made for other projects (`package_files`) lies around the project with a module outside of it that the settings name, and no file that starts programs, a task in `pyproject.toml` included, runs its command line (`command_lines`) or puts it into an image, those in `compose_files` and for development and the `checking_commands` aside |

Some starts are not seen. The command line of a project counts against `local_hosts` in unit files
of systemd only, and against a folder in `projects` nowhere, so these two stay held although a
`Dockerfile`, a Compose file, a `Procfile`, a shell script or the settings of another process manager
starts a server with them (`python manage.py runserver`). And where one of the files that give
variables is named for production, the word for development in the others counts as that of whoever
works on the code, also when the two say nothing about the same program. A variable that a shell script
exports, a unit file sets or another file of a hosting service lists is not read at all, nor is one that
an `ENV` line takes from an `ARG`.

Python code uses a class when it does anything with it but import it or name it in a type, and a
module when it imports it or names it in a text. Three things are no use, because whoever wants the
settings has to ask for them there:

- a branch whose test asks for development by name (`if stage == "dev":`);
- a branch that loads the module, when another branch of the same `if` statement loads the one for
  production;
- the entry of a table under the name of an environment for development, when the table has one for
  production too. The entry `default` is a use.

The name of an environment counts where code chooses it for whoever says nothing: the fallback of a
lookup (`readers`), an argument or a setting with a name that matches `choosers`, the value behind
`or`, `else` or `return`. All other code contradicts the sign, also where nobody can tell what it
does with the class.

The name of an environment counts as well where a file that starts the application gives it to a
variable whose name matches `choosers` and that Python code speaks of: the `environment_files`
(`Dockerfile`, `docker-compose.yml`, `.env`) without those for development and tests and without
`templates`. It does not count when another one of these files is for production, or gives such a
variable the word for it: then the first one is for whoever works on the code.

Files that are no Python code (of a container, a process manager, a shell) name a module by two
parts of its name, or as the value of one of `settings_variables`. They contradict a sign only as
the table says: with settings for production beside them, a container may be one for development.
Files in test scope, the `command_lines` of a project and texts for people confirm and contradict
nothing, but that a start file runs the `command_lines` counts for a project that is named for
tests. Python code that nobody could read, or that is too large to, contradicts every sign, and so
does a scan with too much to compare, which has the `capped` row
`settings-for-development:comparisons`. A sign that is not confirmed leaves the finding misuse
present. A secret beside the address of another machine, by a name in `host_names`, is never held.

### Programs that fill a database

`seed_programs` (once, in `misuse/settings.yaml`) holds the words for programs that fill a database
with data to develop and test with. What a rule for production code finds in one, a hard-coded
secret aside, is Plausible when all of these hold:

- the settings of the project declare the program: the command under `manifest_entry` in a
  `package.json`, or under `configuration_entry` in a file of `configurations`. The program lies
  below the folder of that file and has a name in `names`;
- the module is the program, or the program uses it or names its folder, its own name is in
  `names`, and no production code uses it;
- a test uses a module of the program, other than a test that is named after it;
- nothing in the scan runs the program, or tells people to, but what is for development and tests.
  A file runs it with a command in `commands`, by its file name (which may lack the extension
  behind one of `interpreters`), or by a script of a `package.json` that is there for it (`runners`
  start one). The words of a command may stand on lines of their own with comments between them,
  and a pattern with a star (`db:*`) stands for each script that it fits. A task in one of
  `task_files` runs those that it needs (`task_needs`). A file is for development when the whole
  name of a folder it lies in is in `development_folders`, or the last word of its own name in
  `development_files`; the `system_places` of an image (`usr/local/bin`) say nothing. A script is,
  whatever its folder is called, when its name is in `development` or it has a command in
  `development_commands`, unless its name is in `production`. Any other script, start file,
  container, workflow, document or module counts, whatever its extension unless that is one of
  data, and so does a file that nobody could read.

  A script for development that runs the program counts for whatever starts the application with
  it: another script with a name in `production` (`"start": "npm run dev:db && node server.js"`),
  a container, a start script or code. Scripts with other names that run it are followed the same
  way. So are the scripts for `tests`, but that a build or a release runs these says nothing. A
  file that uses one of the `development_commands` itself, which run the program too, counts like
  one that runs such a script. The `working_files` (documents, workflows, the settings of an
  editor, a Makefile) and the paths in `non-production` do not count here: whoever reads them
  works on the code.

A scan with too many programs or scripts to compare holds nothing for this reason in those it left
out, and has the `capped` row `seed-programs:comparisons`.

### Tokens

A rule for tokens that are decoded without a signature check asks about the decoding call (the
report capture, or an entry of its options) with the `library` it belongs to.

`token_use` follows the decoded token through its function: the locals and private fields it is
bound to, the fields read from it, and what lookups and tests make of them (`getKey(claims.iss)`).
It then looks for calls that verify a token there. `is` is one of:

| `is` | Meaning |
|---|---|
| `verified_first` | every use of the claims stands after a verification of the same token that every path runs, in its arguments (they find the key), or in its callback after the error is turned away. The header, the issuer, the audience and the key id may be read before, and so may tests that refuse the token or choose its key |
| `used_first` | the function verifies tokens, but the claims are used before this one is verified, next to a verification nobody waits for or whose failure is only logged, or while only another token is verified |
| `selects_key` | only fields that select the key are read, the function gives away no more than them or a key, and no verification of this token is seen |
| `undecided` | anything else |

A token that is decoded outside any function is followed through the module. Where other files can
read a name it is bound to, the claims count as used there, unless a check follows on every way
through a block around that place.

The same token means the same variable or member, spelled the same and not given another value in
between; one that takes the value of an unrelated variable or field there holds another token. In
a class, a verification in another method counts when it reads the same field of the
object and the claims are kept private. A verification counts only with a key, and only where it
runs whenever the code after it does: not in a branch, loop or comprehension, not in a `try` whose
handler goes on, not without `await` when it returns a promise. With a callback it verifies nothing
for the code behind it, which runs before the outcome is known. When the file does not show whether
the last argument is a callback or the options (`verify(token, key, onVerified)` with an imported
`onVerified`), its name decides: only one that speaks of options lets the call count as one that
throws, and any other makes the answer `undecided`.

Three things make the answer `undecided` although nothing but the header and the issuer is read
before the check:

- **The function goes on for somebody whose token is not verified.** Once it has tested the
  token, every place where it returns a value, calls the function that lets the caller in
  (`next()`), changes something or simply ends must stand behind the verification or turn the
  caller away: with an exception, an error answer, no value, or `false`. A caller without a token,
  or whose token fails, may go on as nobody when the code tells the two apart
  (`req.member = ...` for a verified one only).
- **The token brings what it is verified with:** its own key (`header.jwk`) or its algorithm,
  also when another call reads that from the token
  (`algorithms=[jwt.get_unverified_header(token)["alg"]]`), or a function that the verification
  asks for the key reads it from the header.
- **The token names the address of its key** (`fetch(issuer + "/keys")`, there or in a function
  of the same file) before a test that refuses every issuer the code does not know. Comparing a
  part of it, or comparing it with request data, is not such a test. A verification that names
  the issuer it expects is as good as one.

`token_from` traces the token back through fields, variables and response bodies. `is` is one of:

| `is` | Meaning |
|---|---|
| `own` | a call of the file that signs it, on every way that gives the token its value: there, or in a function of the file that the code calls |
| `endpoint` | the answer to a request of the same function whose address speaks of a token or user-info endpoint, or the result of an OAuth code exchange. Never over `http://`, never when the request gives the certificate check up, and never when the address begins with something the sender of a request chooses. A function named after an exchange (`exchangeCode`, `fetchToken`) is read when the file defines it, and has to return the answer to a request that it sends. One that stands elsewhere may be given the code that a request brings and nothing else of that request, and a name that leaves open where the token comes from (`fetchToken`) needs a code, a client or the address of an endpoint beside it |
| `sign_in` | an argument of a callback that takes an access token, a refresh token and a final `done` function |
| `session` | a token field of the application's session: one that stands where frameworks keep it (`req.session`, `locals.session`, `from flask import session`), or that a function named after it gives (`getServerSession(options)`, `sessions.open(request)`), which has to return such a session when the file defines it. Not a parameter, a parsed text or a message under that name, nor a field of a message that is called a request; and not when the file puts something else there, or stores a value of a request in the session without verifying a token |
| `parameter` | a parameter of the function that decodes it, when nothing in the scan shows that it comes from outside. A call that passes what a request, a header, a cookie or a message brings shows it, also through a field of the own object or a parameter of the caller; so does a function that a framework calls: a decorator, a default in Python that is no plain `None`, a handler that is handed over as a value (`server.use(readToken)`), a method of a class that extends one of a package (none of `plain_bases`), a method that frameworks call by its name (`validate`), a function that a directive opens to clients (`"use server"`), or a request among its parameters. The other files of the scan are asked about their calls too, by the name the module exports the function under or as the module itself; a caller there that itself only takes the token, when other files can call it, counts as shown, for nobody asks about that one. A call that a relative import leads to another function of the same name does not. Whatever is not read (`load(*arguments)`, a loop variable, a field that nothing in the class fills) counts as shown, except a column of a stored record (`stored_fields`). When a work bound keeps a question from being asked or answered, the finding is listed and the rule writes a capped row. Stands only in `plausible` |

Only `own` rests on the code alone, and a rule can leave such a token out. The others do not prove
that a token is genuine, so they belong in `plausible`, with a note that says what is assumed. A
parameter's name alone never counts.

`tokens` (once, in `misuse/tokens.yaml`) holds the libraries, the names that decide what a use of
a claim is (functions that report, act, test, look something up, convert or refuse; a function of
any other name leaves the answer `undecided`), and in `addresses` what an address that begins
with a value of the token looks like. Each library has:

| Field | Meaning |
|---|---|
| `decoded_by`, `verified_by` | its calls: where the token stands, what else a call must satisfy to verify it, whether it returns a promise (`awaited`), and whether it reports to a function given after the key (`callback`) |
| `signed_by` | its calls that sign a token |
| `selecting` | fields that select the key and may be read before the check |
| `keys` | fields of the header with which a token brings its own key |
| `fixed` | those of `selecting` that a verification may not take from the token, each with the argument that tells it which values to accept (`alg: { name: algorithms }`) |
| `parties` | those of `selecting` that name who issued the token and for whom, each with the option that tells a verification what to expect (`iss: issuer`) |
| `claims` | fields of a decoded token that hold all the claims (`payload`) |

### Text, config and workflow rules

- **text:** `regex` over the raw bytes of any file, `group` holding the value, `secret: true` to
  mask it, `unless_file_text` to skip whole files.
- **config:** `entry` with `name` (normalised key), `key` (raw key regex), `value` (unquoted value
  regex), `secret`, and `unless`: a list of `{key, name, value, not_value, table, not_table, unspaced, not_unspaced}` tests, an entry
  being skipped when every test of one item holds (`not_value` holds when its regex does not match, `not_table` when the table is of another kind, `not_unspaced` when the value reads as something else). The tests read the value with its `\uXXXX` and `\UXXXXXXXX` escapes decoded, a letter in two halves (`\ud83d\udd11`) as one. Three more tests ask about the whole file: `files` and `not_files` (globs or `@set` references), and `other_machine`, whether an entry names another machine to connect to (`host = db.internal`). `plausible` lists items with the same tests, `cause`
  and `note`, contexts that keep an entry at Plausible as in a code rule. `table` is one of the kinds that the predicate `table`
  knows, read from the entries of the file. File formats come from `config_formats` in `secrets.yaml`.
- **workflow:** `check: expression-in-script` (with `scripts` and `safe_functions`) or
  `check: untrusted-checkout` (with `triggers`, `checkout_uses`, `checkout_inputs`, `head_refs`,
  `run_checkouts` and `trusted_guards`, regexes or `@name` references to a shared
  `trusted_guards` list, and `refusal`, see below). Workflow expressions are analysed by their value: comparisons and safe
  functions give booleans, `&&` yields its last operand and `||` either. An untrusted-checkout
  rule skips a job or step whose `if:` requires one of its `trusted_guards` (matched against
  one whole required condition), and splits a checkout value written as one `${{ }}` into the
  values it can yield: a value matching `head_refs` counts unless the `&&` chain choosing it
  requires a guard. Any other value is checked whole, with no guard. A script's first 500
  expressions are read; an expression longer than 2048 tokens or nested deeper than 64 levels
  is read as the dotted paths it holds (a condition or a checkout value as one value with no
  guard), and one with more than 256 paths or alternatives is cut there. Each of these bounds
  writes a capped row for the file.
- **refusal** (of an untrusted-checkout rule): what the checkout action refuses itself, so that a
  step which cannot fetch untrusted code is held at Plausible, with `cause` and `note`. `versions`
  are the first releases that refuse, one for each release line, and `opt_in` the input that
  switches the refusal off. `triggers` says under which triggers it works, and for which activity
  types (an empty list: for every one). `values` says for each checkout input which whole values are
  refused, and `beside_refused` which others are refused once another input of the step always has a
  refused one: only values that name the code of the event and no other. The version is read from
  the tag; a tag of one number (`v7`) is the newest release of its line. A commit id has the version
  that the comment behind it on the same line names, which `version_comment` matches as a whole; a
  comment that names only a line (`# v7`) counts when every release of that line refuses. The
  finding stays listed when anything of this is not known: another reference, an `opt_in` that is an
  expression, a trigger or an activity type that is not covered, `workflow_call` beside the trigger,
  or a value that is neither among `values` nor refused beside another one. It also stays listed
  when something of the workflow can run after the refusal: when the step sets `continue-on-error`
  to anything but `false`, and when the `if:` of any step or job in the file holds a `failure_check`
  (a regex: `always()`, `failure()`, `cancelled()`), or names the `success_check` without requiring
  it as one whole condition. What runs then is not looked at. ("Listed" is what this data decides; a
  rule that is held for review, as `gha.untrusted-checkout` is, lists nothing by default.) Six
  sentences say why, where one of them applies: `earlier` (this version does not refuse yet),
  `unknown_version`, `opted_in`, `failure_ignored`, `runs_after_failure` and `not_covered`.
- **untrusted expressions** (`untrusted_expressions`): an `id`, a `label`, a `pattern` over the
  normalised path, the `triggers` that deliver it, and optionally `trusted_when`, the name of a
  shared `trusted_guards` list. An expression-in-script rule skips that family in a job or step
  whose `if:` requires one of those conditions: the whole condition, or an operand of its
  top-level `&&` chain, matched as a whole. A guard must be false whenever the value is
  attacker-controlled, including when the head repository is gone (null): workflow expressions
  compare null with false as equal, so a fork-flag test is not a same-repository guard.

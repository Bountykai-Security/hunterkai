# Limits

What this version of HunterKai misses, what it lists although it is harmless, and what a report does not
tell you. The README has [the limits that matter most](../README.md#limits) in short. This list is not
complete, and an empty report never means that the code is secure.

[Checks in your code](#checks-in-your-code) ·
[Why a finding is only Plausible](#why-a-finding-is-only-plausible) ·
[Data that is not followed](#data-that-is-not-followed) · [Secrets and settings](#secrets-and-settings) ·
[Files and work limits](#files-and-work-limits) · [Test and example code](#test-and-example-code) ·
[Reports, masks and models](#reports-masks-and-models) · [Diff scans](#diff-scans)

[Supported frameworks and libraries](supported-frameworks.md) has the exact lists: which requests, libraries
and calls HunterKai knows, what it does not see there, and which secrets and settings it does not report.
Where one of these lists belongs to a limit, this page names the limit in short and leads to the list.

## Checks in your code

- **Expect false alarms.** Precision on real code is unmeasured, and there is no measurement of what
  HunterKai misses.
- **Most checks in your code are not evaluated.** HunterKai applies the sanitizers it knows. It
  does not yet evaluate most checks in your code, so a candidate may already be protected. When it
  sees a check on the way of a flow and cannot work out whether it is enough, the finding is only
  Plausible. A finding can stay listed after a sound fix, also after one that our fix notes advise.
- **A check for a role alone does not take a finding off the list.** HunterKai does not work out whom
  such a check lets in, or what these people may do anyway, so a finding that only administrators can
  reach is listed like any other. `--routes` shows the checks it recognised in front of each route. A
  check that is given the value itself, such as `if (req.user.role !== role) return` with `role` from the
  request, is read as a check of that value: when HunterKai cannot work it out, the finding is Plausible
  and the report names the check.
- **A check of your own that refuses internal addresses does not take a request off the list.** HunterKai
  does not judge whether such a check is complete, so the check holds nothing back, also when it is a good
  one or when HunterKai cannot follow it to its code. In JavaScript and TypeScript the finding stays in
  the default list; in Python the whole rule is [held for review](reference.md#commands). The finding says
  where your code looks at the address, when HunterKai saw it. A list of allowed hosts and a signature
  over the address do hold a request at Plausible, and so can a check that only looks like one of these
  two, such as one whose answer your code keeps in a table or a set and looks up there. [Where data can do
  harm](supported-frameworks.md#where-data-can-do-harm-or-is-made-safe) has the exact rules.
- **Data from a login token counts as untrusted, also when your code checked the signature.** The scan
  cannot see who chose the value: a user may have typed the name that your server signed. In Python the
  check changes nothing about such a finding, and many of them can be harmless. In JavaScript, and for
  content that ItsDangerous signed, it is Plausible when HunterKai sees the check. The rules for each
  library stand under ["Signed tokens"](supported-frameworks.md#where-data-can-do-harm-or-is-made-safe).
- **The type of a route parameter is not evaluated in Flask and Django.** A number from `<int:id>`, or
  from `request.args.get("id", type=int)` in Flask, can be listed as an injection.
- **For NestJS, a `ValidationPipe` for the whole application counts only when the code shows that it is
  set before the application starts.** HunterKai does not see it when it stands behind `forRoot()` or in a
  list of providers that is spread into another list. It does not count it either when your code hands the
  module of the application to a function of a library that it does not know, because that function may
  start the application without the pipe. The pipe then holds no finding back.
- **Request data in one field can count as being in all.** When HunterKai cannot tell what class an
  object has, such as a record loaded from a database, data stored in one of its fields counts as being
  in every field. HunterKai also follows an object as a whole when code it cannot see may have written
  request data into it, so a finding may name a field that the program filled itself.

## Why a finding is only Plausible

The default report counts a Plausible finding and does not list it. It can be as real as a candidate, so
read these too: `hunterkai scan . --show plausible` lists them. Those of rules that are [held for
review](reference.md#commands) go to [your coding agent](coding-agents.md#check-before-each-push) as well,
marked as less sure.

Some of the reasons below say what they do not hold. Such a finding can still be Plausible, because its rule
is held for review. In this version that is so for a password, a key or a token that only its name gives
away, in code and in configuration files. A key in a known format is listed, but not a private key. It is
also so for debug mode that Python code switches on in Django or Flask, and for every finding in a workflow
of GitHub Actions.

The README names [the frequent reasons](../README.md#what-the-tiers-mean). These are others, and each finding
names its own:

- an address that Python code sends to another service in the `url` field of a JSON body, because
  whether that service loads it is not visible in your code;
- a request whose address begins with a value from your settings and a slash, with request data behind
  it (`f"{API_URL}/{item}"`), because the data chooses the host only when that value is empty or only a
  scheme;
- a cookie without `Secure` or `HttpOnly` whose name speaks of a login and whose value the program writes
  out itself, as `true`, one digit or a word for a state (`"logged_in"`), when the call does not sign it.
  Such a constant is no credential. This does not hold any other constant, which may be a password or a
  key, nor a cookie named for the `state` or the `nonce` of a login, which must not be constants. A server
  that lets somebody in because of such a cookie has another weakness, because every visitor can set it,
  and HunterKai does not report that one;
- a workflow that checks out the code of a pull request with a version of `actions/checkout` that refuses
  the code of a fork, because the step then fails. This holds only while no `if:` in the file lets a step or
  a job run after a failure. HunterKai takes the version from the tag, or from the comment behind a commit
  id, and does not check whether that comment is true. On GitHub Enterprise Server a tag is the release that
  came with the server, which may be older. We do not know whether the action also refuses under
  `workflow_run` when somebody deleted the fork before that run started. If it does not, such a finding is
  real. A script in another job that clones the fork by its address gives no finding;
- a dangerous option that only a setting of your application switches on. HunterKai compares the setting
  with its default in the code, in `.env` files, in Compose files, in the `ENV` lines of a `Dockerfile` and
  in `[env]` of a `fly.toml`, and does not read what a cluster or a hosting service sets;
- a certificate check that is switched off only for a configured address on the computer itself, only when
  the address of the database asks for it, on a connection that only reads the certificate (HunterKai does
  not follow what other code then does with it), or in a Node.js call whose own options name `localhost` as
  the host;
- debug mode, any host name, a published signing key or a fixed password in settings for development,
  when the other files of the project confirm that nothing uses these settings by default;
- a weakness in a program that fills a database with sample data, when your project declares that
  program, its tests use it, and nothing in the scan runs it for anything but development and tests. This
  does not hold a password or a key that is written in such a program;
- a plain word under the name of a password or a key in a short table of texts, because it may be a
  password that people chose, and a word in small letters under `pwd` among commands of a shell;
- a word under the name of a password or a key with letters outside ASCII (`Contraseña`, `Пароль`,
  `VOTRE_CLÉ`), and a sentence there in a script that is written without spaces (Chinese, Japanese, Thai),
  because captions and hints look like this. This does not hold one with a digit and another sign in it,
  nor one beside a user and a host or in a list of accounts;
- a secret in a configuration file that is named for tests (`testing.ini`, `cypress.env.json`), unless the
  file names another machine. HunterKai does not see whether your application reads the file itself;
- a password that a factory of factory_boy declares for its records, when code outside the tests uses the
  factory or nothing does;
- a value in Python code under the name of a password, a key or a token that reads like a name of the
  code itself: the import path of a class, one word between braces, a condition on another setting, a
  word of its own name (`UPLOAD_TOKEN = "upload"`), or one of several kinds that calls of the same
  function choose from. This does not hold one that the same file compares, signs with or hands to
  a connection, whatever it looks like. HunterKai does not look for such a use in other files;
- a password or a key that Python code names as published, as a default or as bad, and only compares with
  what it was given to refuse it. This does not hold one that the program only warns about, or refuses
  only when another setting asks for the check. HunterKai does not see when another file catches the error
  and goes on, when a start file switches the check off, when no code calls it, or when the code skips it
  for another reason, such as the length of the value;
- a key or a token in a configuration file that a build tool writes into its pages (`NEXT_PUBLIC_`,
  `VITE_`) and that is made for that: its name or its value says so (`VITE_SHOP_PUBLIC_API_KEY`,
  `pk_...`), or a page has to hold this kind of key by the documentation of its provider (an editor, a key
  that can only search or only counts visits). This does not hold any other API key, token, secret or
  password under such a name, and the finding says that every visitor can read it. A key in the format of
  Google API keys is listed, also that of a map. A name that ends in `_ADMIN_KEY`, `_SERVICE_KEY`,
  `_SERVER_KEY`, `_WRITE_KEY` or `_SERVICE_ROLE` says nothing to HunterKai: such a key is reported only
  when its format is known;
- a text in the code that takes the place of a secret nobody has set (`process.env.JWT_SECRET ||
  "secret"`), when the code reaches it only outside production, when the file ends the program without
  the setting, or when the names leave open what the text is for, as `SESSION_KEY` does. Under a name that
  HunterKai does not know, such a text can give [no finding at
  all](supported-frameworks.md#secrets-settings-and-cryptography). HunterKai does not see a check that
  stands in another file, and this does not hold the finding then. In
  JavaScript and TypeScript the whole rule is held for review;
- data that JavaScript code takes out of a login token after it checked the signature, because the scan
  cannot see who chose that value. In Python the check changes nothing about such a finding, and many
  of them can be harmless;
- request data in an argument list that the code builds in steps, as in `command += [name]`, unless it is
  certainly the program that is started or a text that a shell runs, because the engine does not know what
  the program does with its arguments. What `append()` or `extend()` adds to a list that the code begins
  with the name of the program (`command = ["convert"]`) gives no finding at all;
- a value whose quotes the code doubles before it goes inside quotes of SQL text, when HunterKai can tell
  that nothing else in the query comes from a request, because the database and its settings decide
  whether that protects it. This does not hold a query with table or column names that your code quotes
  itself.

## Data that is not followed

In these cases a real weakness usually gives no finding at all.

- **Requests are followed only for the frameworks that HunterKai knows, and not every way in is followed
  there.** An application built on another framework can look clean, and the report does not always name
  that framework. [Where untrusted data enters](supported-frameworks.md#where-untrusted-data-enters) has
  the lists.
- **A library that HunterKai knows is not known in full.** Some dangerous calls of it give no finding.
  [Where data can do harm](supported-frameworks.md#where-data-can-do-harm-or-is-made-safe) names those we
  know of.
- **Command-line tools are barely covered.** Arguments, standard input and environment variables are
  not treated as untrusted, and the report does not say so.
- **Request data is not followed from one step of a request to the next.** What a middleware stores on
  `req`, `res.locals` or Flask's `g` for a later function gives no finding there, and neither do the
  parameters of a FastAPI dependency (`Depends`).
- **In JavaScript, what `push()`, `unshift()` or `splice()` adds to a list is not followed**, nor what
  `add()` puts into a `Set`. SQL text that is collected in a list this way and then joined gives no
  finding.
- **In JavaScript, data is not followed into a function that is called through `.bind()`, `.call()` or
  `.apply()`**, as in `exec.call(null, command)`, nor into one that `util.promisify` wraps when it is your
  own or comes in as a parameter ([the exact
  forms](supported-frameworks.md#when-a-library-has-no-model)).
- **Scan the whole project, not one package of it.** In a scan of the folder `shop`,
  `from . import views` is followed, but `from shop import views` is not, because HunterKai does not know
  what the scanned folder is called.
- **Request data that can only reach the path or the query of a URL is not reported** as request
  forgery or an open redirect. HunterKai looks for code that changes the host afterwards, but does not
  see every such change, for example a host handed to a library in the same object as the URL, or a path
  helper that a library replaces.
- **A text that a shell runs from an argument list is often not reported**, for example
  `subprocess.run(["sh", "-c", script])`, or a script added to such a list with `append`.
- **A file name that a character replacement makes safe is not reported**, for example
  `re.sub(r"[^\w.-]", "_", name)`, when everything a request chooses in the path is one name in a
  directory the program fixes. HunterKai does not see every way to undo that, for example a library
  function that the program replaces with `setattr`.
- **A value in a field that the same function overwrites before other code can read it is not
  followed.** HunterKai keeps the value when it sees code that may read the object in between, but it
  does not see all such code, for example a library that changes a class it got through `type(job)`.
- **In Python, an object stored with `setattr()` is not connected** with what is read back through
  `vars()`.
- **Dependencies are not analysed.** HunterKai does not read the source of your packages. A library it
  has no model for is a gap.
- **Reflection, code loaded by computed names and very dynamic code can hide flows.**
- **HunterKai reads code.** It does not observe a running application.

## Secrets and settings

- **HunterKai looks for only some forms of secrets, settings and cryptography.** A password inside an
  address, for example, is not reported: HunterKai goes by the name of a setting, and a name such as
  `DATABASE_URL` does not say that it holds a secret. [Secrets, settings and
  cryptography](supported-frameworks.md#secrets-settings-and-cryptography) lists what is not reported.
- **Some secrets look like a text or a placeholder.** A caption, a checksum in a table of checksums, a
  placeholder and a text of one to three characters are not reported as secrets. So a password that reads
  as words, among the texts of a translation and with no setting near it, is missed. A default inside
  `${NAME:-default}` is not read. A text such as `change-me` is reported under the name of a key your
  application signs with or of a password it gives itself, because everybody can read it. In files for
  development and tests it is Plausible, also when your project starts with them, and so it is in a folder
  for documents (`docs/`) and in files that people copy (`settings_template.py`). It is skipped in templates
  such as `.env.example`, in Compose files, under the names of what a service hands out, of an API
  key or of a token, and where a login compares the password with it. A single throw-away word such as
  `secret` is skipped, unless the same code signs with it. An entry that is called only `key`, such as
  `key` below `jwt`, is reported only when its format is known.
- **A word that takes the place of a password nobody has set can be missed when the code hands it on
  inside an object**, as in `createAdmin({ db, password: process.env.ADMIN_PASSWORD || "word" })`.
- **HunterKai cannot see how an application is started outside its repository**, so settings for
  development that are used in production by such a start appear as Plausible. So do Django settings that
  answer only the names of their own computer when a `Dockerfile`, a Compose file or a script starts them
  with `python manage.py runserver`.
- **Template files, infrastructure files and other languages are listed as present but not analysed.**
  HunterKai looks for no secrets in them, so a key in a `Dockerfile` or a shell script is not found ([all
  such files](supported-frameworks.md#secrets-settings-and-cryptography)). From a few of them, such as a
  `Dockerfile`, it reads only how the application is started and with which settings.

## Files and work limits

- **Some files are skipped.** These are untracked files that `.gitignore` covers (tracked ones too, when you
  trusted the folder with `hunterkai trust` and it is not the top of its repository), files that look binary
  or minified, a
  bundler's packed chunk with a content hash in its name among them, files larger than 2 MiB and
  vendored folders. The report counts them, and names the source files and folders that ignore rules
  left out. The code of a minified script is not read, but its text is searched for keys of known formats.
  All such scripts together may have 300 MiB; one past that is not searched, and the report does not say
  so.
- **HunterKai's parser does not know every valid form of TypeScript and JSX.** It reads a file with such
  a form only in part, so findings can be missing there. The text report counts these files, and the
  JSON report names each of them. Some calls with type arguments are an exception: the parser can take
  `` sql<Row>`...` `` or `load<typeof import("./a")>("b")` for comparisons. HunterKai then misses the
  call, and the file is not counted.
- **A scan has work limits.** When it reaches one, findings can be missing. The coverage ledger in the
  JSON report names the limit as `capped`. The text report says it only in some cases: it counts the
  files that a limit cut off, but when there are findings, it does not say that a limit stopped a stage
  of the scan. One of them: a local rule reports at most 100 findings of one file.
- **The local checks of a slow file can stop early.** When the queries of the rules take more than 20
  seconds on one file, HunterKai stops them, so it can miss a misuse in that file. It still follows the
  data flows of the file, and the coverage ledger names it. In quoted lines of such a file every string
  that could be a key is masked, because no rule may have come to it. When many files of a scan are that
  slow, the limit falls to one second a file.
- **A file that is too slow to read is given up.** That is a file whose parsing takes longer than 30
  seconds, or one that HunterKai could not finish within a minute, in two tries. None of its findings is
  listed, the JSON report names it, and a pull request job does not fail because of it.
- **A whole scan has no time or memory limit.** A repository made to use memory, for example one call
  with thousands of arguments or thousands of routes that share one very long path, can still take
  several gigabytes.

## Test and example code

- **Findings in test, fixture and example code are not listed**, and `--fail-on` does not count them,
  unless you add `--include-tests`. The report says how many there are. The name of the folder or file
  decides, unless code outside such folders and files imports it.
- **This includes code that runs without an import**: a route that a framework serves from such a folder,
  for example `app/api/test/route.ts`, and a server that `package.json` starts from `examples/`.
- **A module beside your code that only makes data or helps for tests**, by its file name or its classes,
  counts as test code when tests alone use it. So do secrets in a test case class of a known test library
  and in a module of settings that is named for tests. HunterKai does not see that code loads such a
  module by a name or a path it computes.
- **Most local rules, such as the one for passwords, do not run there at all**: not on test code, on
  settings of test runs (`.env.test`, `.env.ci`, `tox.ini`) or on those of a stand-in for a service
  (`emulate.config.yaml`). So `--include-tests` does not show what they would find there. A login for
  another machine in such a file is not reported, unless it has the format of a known provider key.
- **TypeScript files that the project's build leaves out are analysed as production code.** The coverage
  ledger counts them.

## Reports, masks and models

- **Secrets are masked where HunterKai recognises them**, everywhere the same file repeats them and
  in route paths built from them. A secret no rule recognises, a short or encoded one, one that the
  code puts together from variables or function calls, the same value in another file where nothing
  marks it as a secret, and a file or function named after a secret can still appear in a report, in
  the stored results and in what a model receives. Read a report before you share it.
- **A mask can confirm a guess.** It shows up to four first characters, the length and a short hash of
  the secret. That is enough to test guesses, so treat a weak password as disclosed when others can
  read a report that shows its mask.
- **Slices are not free of text.** Before a slice goes to a model, HunterKai drops the comments and
  replaces the string literals it recognises. This is not a guarantee: the names in the code, its
  numbers and text inside JSX are sent as written, and so is text in a literal or comment it does not
  recognise, for example a string that goes on in the next line after a backslash.
- **The cookie finding does not say which flag is missing**, Secure or HttpOnly. Look at the options of
  the cookie it names.

## Diff scans

- **A diff scan is only as reliable as the repository's history.** Whoever controls a `.git`
  directory can make a change look old, so scan a repository that reached you with its `.git` inside,
  such as an archive, without `--diff`. In an untrusted scan HunterKai does not start Git in a
  repository whose `.git` leads elsewhere (a linked worktree, a submodule, borrowed objects, an
  included configuration file): the report says why and lists every finding. To compare your own such
  repository, run `hunterkai trust` on it: Git then reads the files its `.git` names, also on a
  network share.
- **A diff scan can miss a new way into an old finding.** When a change lets data into it from a new
  place, such as another route, the finding counts as new and the report names that place. Without
  `--base-results` HunterKai sees this only when the change is in the function around that place: on
  its line, in its call of a function on the shown path, or as lines deleted between the two. Any
  other change, such as a helper that stops checking the data, is seen with `--base-results` only.
  HunterKai keeps eight places for each finding besides the source it shows, and one way from each, so
  a ninth place or a second way can be missed.
- **Only the last state of the code is looked at.** A diff scan and `hunterkai check` read the files as
  they are now, and not the commits in between. A secret that one commit adds and a later one takes out
  again is not reported, although a push publishes both commits. Treat such a secret as public once it is
  pushed: replace it at the service that it opens.
- **It is not a complete gate for pull requests from forks.** [HunterKai in continuous
  integration](continuous-integration.md) names the ways past it.

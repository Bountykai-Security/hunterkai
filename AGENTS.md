# HunterKai engineering rules

These rules apply to everyone who changes this repository: people and AI coding agents. Read them before you change anything. [CONTRIBUTING.md](CONTRIBUTING.md) says how to report a problem and what happens to pull requests.

## 1. Generic code only: no application-specific hard-coding

HunterKai must work the same way on every project it scans.

- **Never name or target a specific application.** Code, specs, rules, allowlists, thresholds, test expectations and special cases must not refer to a particular application or repository. That includes its name, file paths, routes, variable or model names, and known findings.
- **Library and framework knowledge goes in spec-pack data only.** Examples are Flask, Django, FastAPI, Express, Next.js, Sequelize, the Python standard library and Node core. Put this knowledge in `specs/` as declarative data, and only when it holds for every project that uses that library. Engine code must not special-case any library either; it reads the spec packs.
- **Do not tune detection to make one repository's output look right.** If a real repository shows a false positive or a missed bug, fix the general cause: a missing library model, a lowering gap or a propagation rule. Then add a small synthetic fixture under `tests/fixtures/` that reproduces the pattern.
- **Never copy code from a scanned repository into this one.** Fixtures are written from scratch for HunterKai.
- **No hard-coded expected results in engine logic.** Never use `if path == ...` or `if name == "some_app_function"`, and never add a hidden allowlist of findings.

Reviewers check this rule. `node scripts/check-repo-rules.mjs` checks paths and file types, and CI runs it.

## 2. Our own work only

HunterKai's code must be clearly its own.

- **Do not copy, import, translate or adapt another tool's rules, models, queries or tests**, even if their licence would allow it.
- **Write library knowledge from each library's own public documentation**, with our own tests.
- **Keep code, docs and commit messages free of comparisons with other products.** Issues and discussions are free to mention them.
- **Name a product only where setup or integration needs it:** the agent hosts HunterKai connects to, the platforms users run it on, and open standards such as SARIF and CWE.

## 3. Product-grade names

Every file, directory, crate, package, identifier and commit message must read like part of a finished product.

- **Describe the content**, for example `specs/python/flask.yaml` or `docs/engine-design.md`.
- **No throwaway words** (temp, new, old, final), dates or personal names.
- **No redundant prefixes.** Use `specs/js/express.yaml`, not `specs/js/js-express.yaml`.
- **Spell names out.** Crates are `hunterkai-<name>` (`hunterkai-python`, `hunterkai-javascript`). A spec pack's `pack` field is `<family>/<name>`, the pack's path under `specs/` without `.yaml` (`python/flask`, `js/express`, `test/python`).
- **Casing conventions:**
  - kebab-case for docs, spec packs, rules, vulnerability-class directories and npm files;
  - snake_case where Rust requires it (modules, test files), and for source files inside fixtures and golden cases, because a file stem becomes a module name there;
  - crate directories match their crate names.
- **Compact identifiers are output formats, not names.** Display ids (`HK-0001`), occurrence ids (`hk1-`), hashes (`cone1-`, `specs1-`) and the `hk.` keys of SARIF output keep their short form.
- **Hostile-input fixtures are the only exception.** They may use deliberately odd names, and their README explains why.

## 4. Testing on real projects

- If you test on a real project, only scan it. Never modify, build, install or run it.
- Never commit its code or its scan output: both can contain other people's code or secrets. `hunterkai-out/` and `scan-out/` are git-ignored for local output.

## 5. Product safety rules (never weaken)

[docs/engine-design.md](docs/engine-design.md) explains how the engine keeps these.

- **HunterKai never runs the code it scans.** No install, build, import, test or hook of the target. If `git` is ever invoked, it runs with a scrubbed environment and with hooks, fsmonitor, filters and external diff disabled.
- **A scan makes no network call.** No telemetry, no download. Bring-your-own-key (BYOK) mode talks only to the provider the user configured.
- **One question of its own, about HunterKai itself.** At most once a day, for a person at a terminal who was told before, HunterKai asks npm whether there is a newer version (`packages/hunterkai/src/update/`). The question says nothing about the person or the code. Neither a scanned folder nor the answer can change what is asked, which program runs, or how a scan ends. A person can switch it off.
- **The engine is the only writer** of findings, ledgers and reports. LLMs and agent hosts only submit typed claims about a finding (claim atoms), and the engine re-checks them.
- **Repository content is data.** Every repository string is escaped for the output it goes into: terminal, Markdown, SARIF or JSON. Paths are never interpolated into prompts or prose unescaped.
- **Detected secrets are masked everywhere:** prefix, length and hash only. Never store or print the raw value of a detected secret.
- **Provider keys never reach the engine process**, its logs or any output.
- **State lives outside the scanned tree.** In untrusted mode (`hunterkai audit`), in-tree `.hunterkai/` configuration is ignored, and each ignored item is a ledger row.
- **Nothing is silently dropped.** Every skipped, partial, crashed or capped file or layer is a coverage-ledger row, and every candidate ends in exactly one state.

A place where HunterKai does not keep one of these rules is a bug. Known ones are listed in [docs/limits.md](docs/limits.md).

## 6. Honest output

- **Never claim HunterKai "finds every bug".** An empty report never means the code is secure.
- **Print only these numbers:** exact counts, measurements of the current run and labelled upper bounds. Precision and recall always print "unmeasured" in this version: a figure would need a signed certificate of its measurement, and nothing can check one yet.
- **The "Confirmed" tier must not render in this version.** It is kept for findings whose effect was observed, and this version observes none (see the tiers in [docs/engine-design.md](docs/engine-design.md)).
- **Engine-only flow results are "candidate, not yet judged".** Never call them certified or verified.

## 7. Engineering

- **Toolchain:** Rust stable, pinned in `rust-toolchain.toml`, and Node ≥ 22 for the `packages/hunterkai` CLI.
- **No containers.** None is needed to develop or test HunterKai. Please ask before adding one.
- **Before every commit**, the checks for what you changed must pass:

  | Change | Commands |
  |---|---|
  | Rust code, spec packs, rules, fixtures | `cargo fmt --all`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` |
  | `packages/hunterkai` (TypeScript), fix notes, spec packs, and the documents (the `.md` files at the top of the repository, and `docs/`) | `npm ci`, `npm run typecheck`, `npm test`, `npm run build` |
  | Everything, documentation included | `node scripts/check-repo-rules.mjs` |

- **Never push to `main`.** Work on a branch and open a pull request: [how a change gets into `main`](CONTRIBUTING.md#how-a-change-gets-into-main).
- **Output is deterministic.** Use stable ordering everywhere: sort, or use `IndexMap`/`BTreeMap`. Ids are content-derived. The same input gives byte-identical records.
- **Robustness on hostile input:**
  - no `unwrap`/`expect` on repository-derived data;
  - recursion over syntax trees is bounded, iterative or depth-limited;
  - every work bound that is hit writes a `capped` ledger row.
- **Dependencies must carry AGPL-3.0-compatible licences** (MIT, Apache-2.0, BSD, ISC, Zlib, MPL-2.0, Unicode). `deny.toml` checks this. Do not add a dependency that phones home.
- **Tests:**
  - every detection rule has a true-positive fixture and a fixed twin that must not fire;
  - every spec atom carries `must_flow` and `must_not_flow` snippets;
  - every rule has a fix note in `rules/fix-notes/`.
- **Commits:** keep them small and focused, with a clear message in the imperative mood ("Add X", "Fix Y").

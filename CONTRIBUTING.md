# Contributing

## Issues are welcome

The most useful reports are wrong findings, missed flows, crashes, and libraries or frameworks that
HunterKai does not know.

- **Write a small example for the report.** A few lines you made up that show the problem are enough. Never
  paste private code, secrets or someone else's code. We do not copy your example into HunterKai: when we
  fix the problem, we write a test of our own for it.
- Say which version you used (`hunterkai version`), which command you ran, what you expected and
  what you got.
- **Do not report a vulnerability in HunterKai in an issue.** See [SECURITY.md](SECURITY.md).

Everyone who takes part follows the [code of conduct](CODE_OF_CONDUCT.md).

## Outside code cannot be merged yet

HunterKai is offered under the AGPL and under a commercial licence. To offer both, BountyKai needs
each contributor's permission to license their code both ways. The agreement that gives it is only a
[draft](CLA.md) and not in force. Until the final text is in place, no outside code is merged. You can
open a pull request to show an idea, but please expect it to wait, and open an issue first.

## How a change gets into `main`

Nobody pushes to `main`, the maintainers included. Every change is a pull request:

1. It has to contain the newest commit of `main`, and the checks of the workflow `ci` have to pass, with the
   tests on Linux, macOS and Windows. When the pull request comes from outside the project, a maintainer
   reads it first and then starts them. An administrator can merge while only the check
   `dependency licences and advisories` is red, because a new advisory can make it fail for every pull
   request.
2. Every conversation on it has to be resolved.
3. An administrator of the repository has to accept it. After a further change, they have to do so again.
   GitHub lets nobody approve their own pull request, so an administrator accepts their own by merging it.
4. It is merged as one commit.

From 0.1.0 on, every version on npm is built from this repository only, by the workflow `release`, and only
from a version tag. An administrator creates the tag and approves the packages on npm: [how a version is
released](docs/releasing.md). A pull request cannot publish anything.

## Build and test

You need Rust (rustup installs the version in `rust-toolchain.toml`), a C compiler and Node.js 22 or
newer. No container is needed.

For a change to the engine, the spec packs or the rules:

```sh
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

For a change to the command line or the app in `packages/hunterkai`, to a fix note, to a spec pack, or to a
document (the tests compare the documents with the program):

```sh
npm ci
npm run typecheck
npm test
npm run build
```

Some of these tests start a real engine, and are skipped without one. `ci` runs them too. To run them
yourself, build the engine and name it by its absolute path before `npm test` (on Windows it ends in `.exe`):

```sh
cargo build -p hunterkai-engine
export HUNTERKAI_TEST_ENGINE="$PWD/target/debug/hunterkai-engine"
```

In PowerShell, the second line is `$env:HUNTERKAI_TEST_ENGINE = "$PWD\target\debug\hunterkai-engine.exe"`.

`packages/hunterkai/README.md` is the page on npm: the text of `README.md`, with absolute links. Change both.

For every change:

```sh
node scripts/check-repo-rules.mjs
```

[AGENTS.md](AGENTS.md) has the engineering rules, for people and coding agents alike.
[docs/engine-design.md](docs/engine-design.md) explains how the engine fits together, and
[docs/rpc.md](docs/rpc.md) the contract between the command line and the engine.

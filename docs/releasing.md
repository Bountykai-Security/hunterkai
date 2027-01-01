# Releasing a version

For maintainers. A release is a set of npm packages, `hunterkai` and one engine for each [supported
platform](platforms-and-windows.md), and a GitHub Release with the same files, the engines as
archives and the checksums of all of them.

A version tag starts the workflow `release`. It builds, tests and signs the files, uploads them to a
draft GitHub Release and submits the packages to npm. npm does not offer them, and the draft stays
hidden, until a maintainer approves the packages and publishes the draft.

## Once: let npm trust the workflow

There is no npm token. Every package trusts the release workflow instead, and only to submit a
version for approval.

In the settings of the repository on GitHub, the environment `npm` is open to tags that start with
`v` and to nothing else, and a rule lets only an administrator create such a tag. So a changed
workflow on a branch cannot submit anything.

In the settings of each package on npmjs.com:

1. Under **Trusted Publisher**, add GitHub Actions with the organization `Bountykai-Security`, the
   repository `hunterkai`, the workflow `release.yml` and the environment `npm`. Allow neither
   `npm publish` nor `npm dist-tag`.
2. Under **Publishing access**, choose **Require two-factor authentication and disallow tokens**.

npm does not check a trusted publisher when you save it. A mistake shows up as `ENEEDAUTH` in the
job that submits. To correct it, delete the entry and add a new one. A new entry also expires when
nothing is published with it within two days, so add it shortly before a release.

## Prepare

1. **Raise the version** in `Cargo.toml`, in the commands under "Install" and "In CI" in `README.md` and
   `packages/hunterkai/README.md`, and everywhere in `docs/continuous-integration.md` and
   `docs/platforms-and-windows.md`. Then run:

   ```sh
   cargo update --workspace
   npm version <version> --workspace hunterkai --no-git-tag-version
   node scripts/release-packages.mjs check-version
   ```

   The last command fails when the engine, the npm package and the install commands in the documents
   do not all name the same version. The second README is the page of the package on npm, which
   changes only with the next version.
2. **Describe the version** in `CHANGELOG.md`. The GitHub Release links to it.
3. **Take the model prices again** and correct `packages/hunterkai/prices.json`. A release ships
   prices that are at most seven days old. A rehearsal reports older ones, and a tag stops at them.
4. **Rehearse:**

   ```sh
   gh workflow run release.yml --ref <branch> -f platforms=all
   ```

   This runs everything up to the submission, which npm only simulates. It needs no secret and
   publishes nothing. Its packed files are the artifact `release`, kept for three days. With
   `-f attest=true` it also signs the files, in a public repository only. The signatures go to a
   public log and stay there.
5. **Wait until the workflow `ci` has passed** on the commit you want to tag.

## Tag

```sh
git tag -a v<version> -m "HunterKai <version>" <commit>
git push origin v<version>
```

If a job fails for a reason that is not in the code, such as a network error, choose **Re-run failed
jobs**. Never choose **Re-run all jobs**: a second build of the Windows engine is not identical to
the first, so it would not match what GitHub and npm already hold. The files of the run are kept for
30 days, as long as GitHub can run its jobs again.

If the code has to change, [start again](#start-again).

## Approve the packages

On npmjs.com, open **Staged Packages** in your account settings.

1. **Compare** the name, version, tag and SHASUM of every package with the list in the summary of
   the job `submit to npm`. A package that differs is left over from an earlier attempt, which the
   workflow cannot see. Reject it, and run that job again.
2. **Approve the engines**, and wait until npm offers each of them:

   ```sh
   npm view @hunterkai/engine-<platform>@<version> version
   ```

3. **Approve `hunterkai`.** It comes last because npm installs it without its engine, and reports
   success, while the engine cannot be found.

npm checks every new version first. That usually takes a few minutes, and sometimes longer. Until it
is done, a package cannot be approved, or it is approved and yet listed nowhere: it is no longer
staged, and `npm view` answers `E404`. The **Versions** tab of the package can show it as
"Validating". Nothing is lost, so wait. If a version is still missing after an hour, ask [npm
Support](https://www.npmjs.com/support), or give its number up: reject the other packages and raise
the version.

## Try them, then make them the default

`hunterkai` now has the tag `next`, so `npm install hunterkai` still gives the version before.

1. **Test what is on npm:**

   ```sh
   gh workflow run release-verify.yml -f version=<version>
   ```

   This checks that the release workflow signed these files for the commit of the tag, installs them
   by name on every platform, and compares the findings with those of the release run.
2. **Move `latest`:** `npm dist-tag add hunterkai@<version> latest`. From then on, HunterKai tells the
   people who use it in a terminal that there is a newer version, once it has asked npm. It asks at
   most once a day.
3. **Publish the draft** on the releases page of the repository. Its files are final from then on.

If npm cannot be used that day, publish the draft first. Its text says how to
[install from two files](#install-from-two-files).

## The npm packages inside `hunterkai`

`hunterkai` needs npm packages of others, most of them only indirectly. If npm fetched them, it would
choose the versions of the indirect ones on the day somebody installs, and a hijacked release of one
would reach every new user without a release of ours. So the package `hunterkai` contains all of them
(`bundleDependencies`), and npm fetches only the engine of the platform besides, by its exact version.
A lock file inside the package would not do: npm 12 ignores it.

The workflow takes the packages from `package-lock.json`: `npm ci` installs exactly these and
compares each with its SHA-512. Type declarations, TypeScript sources and source maps stay out,
because no program loads them. The check of the packed files and the install test fail when a package
is missing or has another version, so there is no list to maintain. Only a package that ships no
licence text needs one in `scripts/third-party-texts`; the workflow stops and names the file.

The price is that a correction in one of these packages reaches users only with a new version of
HunterKai. An advisory that affects HunterKai therefore needs a release. `npm audit`, which the
workflow `ci` runs, reports advisories.

npm, pnpm and Bun install what is in the package and fetch none of these packages. Yarn does fetch
them, and chooses the versions of the indirect ones itself.

Two limits of npm:

- **A mirror of npm has to pass on the field `bundleDependencies`.** Without it, npm chooses the
  versions itself and does not say so. Behind such a mirror, [install from two
  files](#install-from-two-files), which needs no registry.
- **npm 12 needs `--allow-remote=all`** to add or update `hunterkai` with `--package-lock-only` or
  `--dry-run`, because the package contains other packages. An ordinary `npm install` needs nothing.

## Install from two files

The GitHub Release holds the npm packages too. They help where npm, or a company's mirror of it,
does not offer a version. Download `hunterkai-<version>.tgz` and the
`hunterkai-engine-<platform>-<version>.tgz` of the platform into one folder, and run there:

```sh
npm install -g --offline ./hunterkai-<version>.tgz ./hunterkai-engine-<platform>-<version>.tgz
```

npm fetches nothing else. `--offline` keeps it from asking a registry for the engines of the other
platforms, which takes minutes where none can be reached. On Windows the installation can take a
minute or two.

## Start again

As long as no package is approved and the GitHub Release is a draft, the same version can be tagged
again:

1. **Reject every package** of the version on npm. A version that npm still holds counts as
   submitted, and the new files would never arrive there.
2. **Delete the draft** and the tag. Only an administrator can delete a tag, and nobody can once its
   release is public:

   ```sh
   git push --delete origin v<version>
   git tag --delete v<version>
   ```

3. Correct the code with a pull request, and tag the new commit on `main`.

After the first approval, or once the GitHub Release is public, the version is used up. Raise it
instead.

To release without one platform, take it out of `PLATFORMS` in `scripts/release-packages.mjs`, out
of `SUPPORTED_PLATFORMS` in `packages/hunterkai/src/engine/locate.ts`, and out of the documents.

## When a published version is bad

A version on npm is final. It cannot be replaced, and its number stays used even after
`npm unpublish`. So do not remove it, and fix it with the next version:

1. **Send new users back** to the last good version, if there is one:
   `npm dist-tag add hunterkai@<good version> latest`
2. **Warn everyone who installs or already uses the bad one:**
   `npm deprecate hunterkai@<bad version> "<what is wrong>. Install <good version>."`
   npm shows the message to whoever installs that version. HunterKai shows it to people who have that
   version, in the app and after a report in a terminal, once it has asked npm. It asks at most once a
   day ([newer and withdrawn versions](reference.md#newer-and-withdrawn-versions)). It shows the first
   200 characters, so say the most important thing first. The message does not reach people who
   switched the question off, who use HunterKai only in CI or through a coding agent, or whose network
   does not let it reach npm. It may also miss people whose scans take only a second or so, because
   such a scan may end before npm answers. For all of them, write it at the top of the release on
   GitHub too.
3. **Release the correction** under the next version, and move `latest` to it. HunterKai never offers
   a version that is deprecated itself.
4. **When the warning was a mistake,** take it back with an empty message:
   `npm deprecate hunterkai@<version> ""`

The engine packages need none of this, because `hunterkai` asks for the engine of its own version.

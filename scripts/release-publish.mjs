#!/usr/bin/env node
// Hands the checked files of a release to a draft GitHub Release and to npm's staging area. A
// person publishes both afterwards (docs/releasing.md); nothing here can make a version public.
//
//   node scripts/release-publish.mjs checksums --packages <dir> --platforms <list>
//       print the npm packages with the tag and the checksum each must have at its approval
//   node scripts/release-publish.mjs draft --packages <dir> --platforms <list> --repository <owner/name>
//       create the draft release of the version's tag; needs the GitHub CLI, logged in
//   node scripts/release-publish.mjs stage --packages <dir> --platforms <list> [--dry-run]
//       submit the npm packages for approval; needs npm 11.15 or newer and, without --dry-run, the
//       identity of the release workflow
//   node scripts/release-publish.mjs --self-test
//
// Every command can be run again: it adds what is still missing, and it stops when the draft or a
// published package already holds another file than the one it was given.

import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { choosePlatforms, installFromFiles, packageName, packedFile, releaseProblems, releaseVersion } from './release-packages.mjs';

/** The first npm that can submit a package for approval (major, minor). */
const STAGING_NPM = [11, 15];

/** Runs a program to its end and returns its status and output. */
function runProgram(command, args, { input } = {}) {
  const { status, stdout, stderr, error } = spawnSync(command, args, { encoding: 'utf8', input, maxBuffer: 64 * 1024 * 1024 });
  if (error) throw new Error(`${command} cannot be started: ${error.message}`);
  return { status, stdout, stderr };
}

const digest = (algorithm, file, encoding) => createHash(algorithm).update(readFileSync(file)).digest(encoding);

/**
 * The npm packages of a release, in the order in which they must be submitted and approved: npm
 * installs `hunterkai` without its engine, and reports success, while the engine cannot be found.
 * For the same reason `hunterkai` gets the tag `next`. Whoever releases moves `latest`, once the
 * published packages were tried.
 */
export function npmPackages({ dir, platforms, version }) {
  const entry = (name, file, tag) => ({ name, version, tag, file, shasum: digest('sha1', path.join(dir, file), 'hex') });
  return [
    ...platforms.map((platform) => entry(packageName(platform), packedFile.engine(platform, version), 'latest')),
    entry('hunterkai', packedFile.main(version), 'next'),
  ];
}

/** The integrity value of a published version, or `undefined` when npm does not offer the version. */
function publishedIntegrity(spec, run) {
  const { status, stdout, stderr } = run('npm', ['view', spec, 'dist.integrity', '--json', '--prefer-online']);
  if (status === 0) return JSON.parse(stdout);
  if (/\bE404\b/.test(stderr)) return undefined;
  throw new Error(`npm does not say whether ${spec} is published:\n${stderr}`);
}

/**
 * Submits the packages for approval and stops at the first that npm refuses, so `hunterkai` is never
 * submitted without its engines. A version that is submitted already counts as done. Whether npm
 * holds the same file for it is not visible to the release workflow: the approval compares checksums.
 */
export function stagePackages({ dir, packages, dryRun }, run = runProgram, log = console.log) {
  const npm = run('npm', ['--version']).stdout.trim();
  const [major, minor] = npm.split('.').map(Number);
  if (!(major > STAGING_NPM[0] || (major === STAGING_NPM[0] && minor >= STAGING_NPM[1]))) {
    throw new Error(`npm ${npm} cannot submit packages for approval: use npm ${STAGING_NPM.join('.')} or newer`);
  }
  for (const { name, version, tag, file } of packages) {
    const spec = `${name}@${version}`;
    const packed = path.resolve(dir, file);
    const published = publishedIntegrity(spec, run);
    if (published !== undefined) {
      if (published !== `sha512-${digest('sha512', packed, 'base64')}`) {
        throw new Error(`${spec} is already published with another content. A published version is final: raise the version`);
      }
      log(`${spec} is already published, with the same content`);
      continue;
    }
    // Only the verbose log says why npm did not accept the identity of the workflow.
    const args = ['stage', 'publish', packed, '--tag', tag, '--access', 'public', '--loglevel', 'verbose'];
    const { status, stderr } = run('npm', dryRun ? [...args, '--dry-run'] : args);
    log(stderr);
    if (status === 0) {
      log(dryRun ? `${spec} can be submitted with the tag ${tag} (dry run)` : `${spec} is submitted with the tag ${tag}`);
    } else if (/\bE409\b/.test(stderr) && /previously (published|staged) version/.test(stderr)) {
      log(`${spec} was submitted before: compare its checksum at the approval`);
    } else if (/\bENEEDAUTH\b/.test(stderr)) {
      throw new Error(
        `npm did not accept this workflow as the publisher of ${name}. The trusted publisher in the package's settings must ` +
          'name this repository, the workflow release.yml and the environment npm. A new one expires when nothing is published with ' +
          'it within two days',
      );
    } else {
      throw new Error(`npm did not accept ${spec}; its reason is above`);
    }
  }
}

/** The text of the GitHub Release. */
export function releaseNotes({ version, platforms, repository }) {
  const address = `https://github.com/${repository}`;
  return `[CHANGELOG.md](${address}/blob/v${version}/CHANGELOG.md) says what this version brings.

## Install

\`\`\`sh
npm install -g hunterkai@${version}
\`\`\`

## Install from the files below

If npm does not offer you these packages, for example because your mirror does not have them yet, download \`${packedFile.main(version)}\` and the \`${packedFile.engine('<platform>', version)}\` of your platform into one folder. \`<platform>\` is one of ${platforms.map((p) => `\`${p}\``).join(', ')}. Run in that folder:

\`\`\`sh
npm ${installFromFiles('<platform>', version).join(' ')}
\`\`\`

npm fetches nothing else. \`--offline\` keeps it from asking a registry for the engines of the other platforms, which takes minutes where none can be reached. On Windows the installation can take a minute or two. The \`.tar.gz\` files hold the engine alone.

## Check a download

\`SHA256SUMS\` lists the checksums. A checksum finds a damaged file; it does not prove who built it. That is what the signed record of every file in the list is for: it names the workflow and the commit that built the file. The GitHub CLI checks it:

\`\`\`sh
gh attestation verify <file> --repo ${repository} --signer-workflow ${repository}/.github/workflows/release.yml --source-ref refs/tags/v${version}
\`\`\`
`;
}

/**
 * Creates the draft GitHub Release of `tag` with every file of `dir`, or adds what a draft lacks
 * after a failed run. The files of another run are never replaced: npm may hold those already.
 */
export function draftRelease({ dir, tag, title, notes }, run = runProgram, log = console.log) {
  const gh = (args, options) => {
    const result = run('gh', ['release', ...args], options);
    if (result.status !== 0) throw new Error(`gh release ${args[0]} failed:\n${result.stderr}`);
    return result.stdout;
  };
  const files = readdirSync(dir).sort();
  const inDir = (names) => names.map((name) => path.join(dir, name));
  const present = run('gh', ['release', 'view', tag, '--json', 'isDraft,assets']);
  if (present.status !== 0 && /release not found/i.test(present.stderr)) {
    gh(['create', tag, ...inDir(files), '--draft', '--verify-tag', '--title', title, '--notes-file', '-'], { input: notes });
    log(`the draft release ${tag} holds ${files.length} files`);
    return;
  }
  if (present.status !== 0) throw new Error(`gh release view failed:\n${present.stderr}`);
  const { isDraft, assets } = JSON.parse(present.stdout);
  if (!isDraft) throw new Error(`the release ${tag} is already public. A public release is final: raise the version`);
  const held = new Map(assets.filter((a) => a.state === 'uploaded').map((a) => [a.name, a.digest]));
  const others = [...held].filter(([name, sha256]) => !files.includes(name) || sha256 !== `sha256:${digest('sha256', path.join(dir, name), 'hex')}`);
  if (others.length > 0) {
    throw new Error(
      `the draft release ${tag} holds files of another run: ${others.map(([name]) => name).join(', ')}. ` +
        'Reject the submitted npm packages, delete the draft and the tag, and tag again',
    );
  }
  const missing = files.filter((file) => !held.has(file));
  // An upload that broke off leaves an unfinished file behind, which has to be replaced.
  if (missing.length > 0) gh(['upload', tag, ...inDir(missing), '--clobber']);
  log(`the draft release ${tag} was there; files added: ${missing.join(', ') || 'none'}`);
}

/** Tries both hand-overs on stand-ins for the GitHub CLI and npm, which keep what they are given. */
function selfTest() {
  const assert = (ok, what) => {
    if (!ok) throw new Error(`self-test: ${what}`);
  };
  const problem = (action) => {
    try {
      action();
      return '';
    } catch (error) {
      return error.message;
    }
  };
  const answer = (status, stdout = '', stderr = '') => ({ status, stdout, stderr });
  const quiet = () => {};
  const version = '1.2.3';
  const platforms = ['linux-x64', 'win32-x64'];
  const dir = mkdtempSync(path.join(tmpdir(), 'release-publish-'));
  try {
    const names = [...platforms.map((p) => packedFile.engine(p, version)), packedFile.main(version), 'SHA256SUMS'].sort();
    for (const name of names) writeFileSync(path.join(dir, name), `the content of ${name}`);

    // GitHub: `release` is what it holds, `failure` an answer that only the next command gets.
    const github = { release: undefined, failure: undefined, uploads: [], create: [], notes: '' };
    const asset = (file) => ({ name: path.basename(file), state: 'uploaded', digest: `sha256:${digest('sha256', file, 'hex')}` });
    const gh = (command, [, action, , ...rest], { input } = {}) => {
      const { failure } = github;
      github.failure = undefined;
      if (failure) return failure;
      if (action === 'view') return github.release ? answer(0, JSON.stringify(github.release)) : answer(1, '', 'release not found');
      const files = rest.filter((arg) => arg.startsWith(dir)).map(asset);
      if (action === 'create') Object.assign(github, { release: { isDraft: true, assets: [] }, create: rest, notes: input });
      const kept = github.release.assets.filter((held) => !files.some((file) => file.name === held.name));
      if (kept.length < github.release.assets.length && !rest.includes('--clobber')) return answer(1, '', 'asset under the same name already exists');
      github.release.assets = [...kept, ...files];
      if (action === 'upload') github.uploads.push(...files.map((file) => file.name));
      return answer(0);
    };
    const notes = releaseNotes({ version, platforms, repository: 'sample/tool' });
    const fromFiles = (named) => `\nnpm install -g --offline ./hunterkai-${named}.tgz ./hunterkai-engine-<platform>-${named}.tgz\n`;
    assert(notes.includes(fromFiles(version)), 'the notes lack the two-file install');
    const signedBy = `--repo sample/tool --signer-workflow sample/tool/.github/workflows/release.yml --source-ref refs/tags/v${version}`;
    assert(notes.includes(`gh attestation verify <file> ${signedBy}\n`), 'the notes do not name the workflow and the tag that must have built a file');
    const document = readFileSync(new URL('../docs/releasing.md', import.meta.url), 'utf8');
    assert(document.includes(fromFiles('<version>')), 'docs/releasing.md installs the two files with another command');
    const draft = () => draftRelease({ dir, tag: `v${version}`, title: 'Sample', notes }, gh, quiet);
    draft();
    assert(github.create.includes('--draft') && github.create.includes('--verify-tag'), 'the release is not created as a draft of an existing tag');
    assert(github.notes === notes && github.release.assets.map((a) => a.name).join() === names.join(), 'the draft lacks its text or a file');
    draft();
    assert(github.uploads.length === 0, 'a complete draft is changed');
    github.release.assets[0] = { ...github.release.assets[0], state: 'starter', digest: null };
    assert(problem(draft) === '' && github.uploads.join() === names[0], 'an unfinished upload is not replaced');
    github.release.assets[1].digest = 'sha256:00';
    assert(/files of another run: hunterkai-/.test(problem(draft)), 'a draft with other files is accepted');
    github.release = { isDraft: false, assets: [] };
    assert(/already public/.test(problem(draft)), 'a public release is changed');
    github.failure = answer(1, '', 'HTTP 502: Bad Gateway');
    assert(/^gh release view failed:\nHTTP 502/.test(problem(draft)), 'a failure of GitHub is taken for a missing release');

    // npm: `published` and `staged` map a version to the content npm holds for it.
    const packages = npmPackages({ dir, platforms, version });
    assert(packages.map((p) => `${p.name} ${p.tag}`).join() === '@hunterkai/engine-linux-x64 latest,@hunterkai/engine-win32-x64 latest,hunterkai next', 'the order or the tags are wrong');
    const integrity = (file) => `sha512-${digest('sha512', path.join(dir, file), 'base64')}`;
    const registry = { npm: '11.19.0', published: new Map(), staged: new Map(), refused: undefined, unavailable: false, dryRuns: 0 };
    const npm = (command, args) => {
      if (args[0] === '--version') return answer(0, `${registry.npm}\n`);
      if (args[0] === 'view') {
        if (registry.unavailable) return answer(1, '', 'npm error code E503');
        const found = registry.published.get(args[1]);
        return found ? answer(0, JSON.stringify(found)) : answer(1, '', `npm error code E404\nnpm error 404 No match found for version ${version}`);
      }
      const { name, file, tag } = packages.find((p) => args[2] === path.resolve(dir, p.file));
      assert(args.slice(0, 2).join(' ') === 'stage publish' && args[args.indexOf('--tag') + 1] === tag, `${name} is not submitted with its tag`);
      if (registry.refused?.name === name) return answer(1, '', registry.refused.stderr);
      if (args.includes('--dry-run')) {
        registry.dryRuns += 1;
        return answer(0);
      }
      const spec = `${name}@${version}`;
      if (registry.staged.has(spec)) return answer(1, '', `npm error code E409\nnpm error 409 Conflict - Cannot stage previously published version "${version}".`);
      registry.staged.set(spec, integrity(file));
      return answer(0);
    };
    const stage = (dryRun = false) => stagePackages({ dir, packages, dryRun }, npm, quiet);
    stage(true);
    assert(registry.dryRuns === packages.length && registry.staged.size === 0, 'the dry run submits a package');
    registry.refused = { name: '@hunterkai/engine-win32-x64', stderr: 'npm error code ENEEDAUTH' };
    assert(/trusted publisher/.test(problem(stage)), 'a refused identity is not explained');
    assert(registry.staged.size === 1, 'the submission goes on after an engine was refused');
    registry.refused = undefined;
    stage();
    assert(registry.staged.size === packages.length, 'a second run does not submit what was missing');
    stage();
    registry.refused = { name: 'hunterkai', stderr: 'npm error code E409\nnpm error 409 Conflict - The request could not be completed due to a conflict.' };
    assert(/did not accept hunterkai/.test(problem(stage)), 'every conflict is taken for a version that was submitted before');
    registry.refused = undefined;
    registry.published.set(`hunterkai@${version}`, integrity(packedFile.main(version)));
    stage();
    registry.published.set(`hunterkai@${version}`, integrity('SHA256SUMS'));
    assert(/another content/.test(problem(stage)), 'a published version with another content is accepted');
    registry.unavailable = true;
    assert(/does not say whether/.test(problem(stage)), 'a failure of npm is taken for a version that is not published');
    registry.npm = '11.14.1';
    assert(/11\.15/.test(problem(stage)), 'an npm without staged publishing is accepted');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
  console.log('release-publish: self-test passed');
}

function main(argv) {
  const [command, ...rest] = argv;
  const option = (name) => {
    const i = rest.indexOf(`--${name}`);
    if (i < 0 || rest[i + 1] === undefined) throw new Error(`--${name} is required`);
    return rest[i + 1];
  };
  if (command === '--self-test') return selfTest();
  if (!['checksums', 'draft', 'stage'].includes(command)) throw new Error('usage: release-publish.mjs checksums | draft | stage | --self-test');

  const dir = option('packages');
  const platforms = choosePlatforms(option('platforms'));
  const version = releaseVersion();
  const problems = releaseProblems({ dir, platforms });
  if (problems.length > 0) throw new Error(`the packed files are not a release:\n  ${problems.join('\n  ')}`);
  const packages = npmPackages({ dir, platforms, version });
  if (command === 'checksums') {
    const rows = packages.map((p) => JSON.stringify({ name: p.name, version, tag: p.tag, shasum: p.shasum }));
    console.log(`[\n  ${rows.join(',\n  ')}\n]`);
  } else if (command === 'draft') {
    const repository = option('repository');
    const title = `HunterKai ${version}${version.startsWith('0.') ? ' (preview)' : ''}`;
    draftRelease({ dir, tag: `v${version}`, title, notes: releaseNotes({ version, platforms, repository }) });
  } else {
    stagePackages({ dir, packages, dryRun: rest.includes('--dry-run') });
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    main(process.argv.slice(2));
  } catch (error) {
    console.error(`release-publish: ${error.message}`);
    process.exitCode = 1;
  }
}

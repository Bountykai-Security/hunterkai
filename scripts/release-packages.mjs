#!/usr/bin/env node
// Assembles and checks the npm packages of a release. Every engine package is generated here and
// never written by hand, so its name, version, digest and mode are the ones the CLI's locator
// expects (packages/hunterkai/src/engine/locate.ts).
//
//   node scripts/release-packages.mjs check-version [<tag>]
//       print the version; fail when the manifests, the tag, or the install commands in the
//       documents name different ones
//   node scripts/release-packages.mjs platforms <list>
//       print the jobs of the release workflow, and the oldest glibc of its Linux engines, for
//       "all" or a list such as "linux-x64 win32-x64"
//   node scripts/release-packages.mjs engine --platform <name> --engine <file> --notices <file> --out <dir>
//   node scripts/release-packages.mjs main --out <dir>          (after npm ci and npm run build)
//   node scripts/release-packages.mjs check --packages <dir> --platforms <list> [--assembled <dir>]
//       check packed files: names, versions, digests, licence texts, file modes, SHA256SUMS; with
//       the directory that "main" wrote, also that npm pack left nothing out that a program loads
//   node scripts/release-packages.mjs --self-test
//
// The CLI package gets its optionalDependencies here, not in the committed package.json: npm ci
// fails on a dependency that is not published yet, and the engines are published with each release.
//
// It also carries the packages of others that it needs (bundleDependencies), in the versions of
// package-lock.json. Otherwise npm would choose the versions of the indirect ones on the day a user
// installs, and a hijacked release of any of them would reach new users at once. A lock file inside
// the package does not do this: npm 12 ignores npm-shrinkwrap.json there, and earlier versions
// ignore it when the package is installed from a file. The engines stay outside, because npm takes
// a bundle as it is and would install those of every platform.

import { createHash } from 'node:crypto';
import { chmodSync, copyFileSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { gunzipSync, gzipSync } from 'node:zlib';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const REGISTRY = 'https://registry.npmjs.org';

/**
 * The supported platforms, under Node's platform and architecture names: the Rust target, the
 * machine that builds it, and the machine, older where there is one, that installs and tests it.
 * Both macOS engines are built on one machine. A Linux engine starts only where the C library is
 * as recent as on the machine that built it, so Linux builds on the oldest image there is.
 */
export const PLATFORMS = {
  'linux-x64': { triple: 'x86_64-unknown-linux-gnu', build: 'ubuntu-22.04', test: 'ubuntu-22.04' },
  'linux-arm64': { triple: 'aarch64-unknown-linux-gnu', build: 'ubuntu-22.04-arm', test: 'ubuntu-22.04-arm' },
  'darwin-arm64': { triple: 'aarch64-apple-darwin', build: 'macos-15', test: 'macos-15' },
  'darwin-x64': { triple: 'x86_64-apple-darwin', build: 'macos-15', test: 'macos-15-intel' },
  'win32-x64': { triple: 'x86_64-pc-windows-msvc', build: 'windows-2025', test: 'windows-2022' },
};

/**
 * The oldest version of the GNU C library (glibc) the Linux engines start with: that of their build
 * machine. GitHub removes that machine's image on 17 April 2027; the oldest one left has glibc 2.39.
 */
export const GLIBC_VERSION = '2.35';

const readJson = (file) => JSON.parse(readFileSync(file, 'utf8'));
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
/** The npm package that holds the engine of a platform. */
export const packageName = (platform) => `@hunterkai/engine-${platform}`;
const engineFile = (platform) => (platform.startsWith('win32-') ? 'hunterkai-engine.exe' : 'hunterkai-engine');

/** The names of the packed files of a release. */
export const packedFile = {
  main: (version) => `hunterkai-${version}.tgz`,
  engine: (platform, version) => `hunterkai-engine-${platform}-${version}.tgz`,
  archive: (platform, version) => `hunterkai-engine-${version}-${platform}.tar.gz`,
};

/**
 * The arguments of npm that install a release from its packed files, in the folder that holds them.
 * npm needs nothing else, but without `--offline` it asks a registry for the engines of the other
 * platforms, which takes minutes where none can be reached.
 */
export const installFromFiles = (platform, version) => [
  'install',
  '-g',
  '--offline',
  `./${packedFile.main(version)}`,
  `./${packedFile.engine(platform, version)}`,
];

/** The one version of a release, which the Cargo workspace and the npm package both name. */
export function releaseVersion(root = ROOT) {
  const cargo = /^\[workspace\.package\]$[^[]*?^version = "([^"]+)"$/m.exec(readFileSync(path.join(root, 'Cargo.toml'), 'utf8'))?.[1];
  const npm = readJson(path.join(root, 'packages/hunterkai/package.json')).version;
  const lock = readJson(path.join(root, 'package-lock.json')).packages['packages/hunterkai'].version;
  if (!cargo || cargo !== npm || cargo !== lock) {
    throw new Error(`versions differ: Cargo.toml ${cargo}, packages/hunterkai/package.json ${npm}, package-lock.json ${lock}`);
  }
  return cargo;
}

/**
 * Every place where a README or a document installs another version than `version`, as
 * "file:line: name@version".
 */
function otherVersionsInDocuments(version, root) {
  const docs = readdirSync(path.join(root, 'docs'), { recursive: true }).filter((file) => file.endsWith('.md')).sort();
  const files = ['README.md', 'packages/hunterkai/README.md', ...docs.map((file) => `docs/${file.split(path.sep).join('/')}`)];
  const places = [];
  for (const file of files) {
    for (const [index, line] of readFileSync(path.join(root, file), 'utf8').split('\n').entries()) {
      for (const [spec, named] of line.matchAll(/(?:@hunterkai\/engine-[a-z0-9-]+|\bhunterkai)@(\d(?:[\w.-]*\w)?)/g)) {
        if (named !== version) places.push(`${file}:${index + 1}: ${spec}`);
      }
    }
  }
  return places;
}

/** The version of a release, when the manifests, the tag and the documents all name the same one. */
export function checkVersion(tag, root = ROOT) {
  const version = releaseVersion(root);
  if (tag !== undefined && tag !== `v${version}`) throw new Error(`tag ${tag} does not name version ${version}`);
  const others = otherVersionsInDocuments(version, root);
  if (others.length > 0) throw new Error(`the documents install another version than ${version}:\n  ${others.join('\n  ')}`);
  return version;
}

/** The platforms a list names, in the order of [`PLATFORMS`]; "all" or an empty list is every one. */
export function choosePlatforms(list) {
  const named = list.split(/[\s,]+/).filter(Boolean);
  const all = Object.keys(PLATFORMS);
  if (named.length === 0 || (named.length === 1 && named[0] === 'all')) return all;
  for (const name of named) if (!all.includes(name)) throw new Error(`unknown platform ${name}: use all, or some of ${all.join(' ')}`);
  return all.filter((name) => named.includes(name));
}

/** The build jobs (one a machine) and test jobs (one a platform) for a list of platforms. */
export function releaseJobs(platforms) {
  const builds = new Map();
  for (const name of platforms) {
    const { build, triple } = PLATFORMS[name];
    builds.set(build, [...(builds.get(build) ?? []), `${name}=${triple}`]);
  }
  return {
    builds: [...builds].map(([runner, targets]) => ({ runner, targets: targets.join(' ') })),
    tests: platforms.map((name) => ({ platform: name, runner: PLATFORMS[name].test })),
  };
}

/** Fails unless the first bytes are the format and machine of `platform`, so two files cannot be swapped. */
export function checkExecutable(file, platform) {
  const hex = (at, length) => file.subarray(at, at + length).toString('hex');
  const matches = {
    'linux-x64': () => hex(0, 5) === '7f454c4602' && file.readUInt16LE(18) === 0x3e,
    'linux-arm64': () => hex(0, 5) === '7f454c4602' && file.readUInt16LE(18) === 0xb7,
    'darwin-x64': () => hex(0, 4) === 'cffaedfe' && file.readUInt32LE(4) === 0x01000007,
    'darwin-arm64': () => hex(0, 4) === 'cffaedfe' && file.readUInt32LE(4) === 0x0100000c,
    'win32-x64': () => hex(0, 2) === '4d5a' && file.readUInt16LE(file.readUInt32LE(0x3c) + 4) === 0x8664,
  }[platform];
  let ok = false;
  try {
    ok = matches();
  } catch {
    // Too short to hold the header.
  }
  if (!ok) throw new Error(`the engine is not a ${platform} executable`);
}

/** Writes the engine package of one platform to `out` and returns its manifest. */
export function enginePackage({ platform, engine, notices, out, root = ROOT }) {
  if (!Object.hasOwn(PLATFORMS, platform)) throw new Error(`unknown platform ${platform}`);
  const version = releaseVersion(root);
  const [os, cpu] = platform.split('-');
  const bytes = readFileSync(engine);
  checkExecutable(bytes, platform);
  const file = engineFile(platform);
  rmSync(out, { recursive: true, force: true });
  mkdirSync(path.join(out, 'bin'), { recursive: true });
  writeFileSync(path.join(out, 'bin', file), bytes);
  // A workflow artifact loses the executable bit, and npm keeps the mode it finds here.
  chmodSync(path.join(out, 'bin', file), 0o755);
  copyFileSync(path.join(root, 'LICENSE'), path.join(out, 'LICENSE'));
  copyFileSync(notices, path.join(out, 'THIRD-PARTY-NOTICES.txt'));
  const main = readJson(path.join(root, 'packages/hunterkai/package.json'));
  const manifest = {
    name: packageName(platform),
    version,
    description: `The HunterKai engine for ${platform}. Install the hunterkai package instead of this one.`,
    license: main.license,
    repository: { type: 'git', url: main.repository.url },
    homepage: main.homepage,
    bugs: main.bugs,
    os: [os],
    cpu: [cpu],
    ...(os === 'linux' ? { libc: ['glibc'] } : {}),
    engines: main.engines,
    preferUnplugged: true,
    files: ['bin/', 'LICENSE', 'THIRD-PARTY-NOTICES.txt', 'README.md'],
    publishConfig: { access: 'public' },
    hunterkai: { engine: `bin/${file}`, sha256: sha256(bytes) },
  };
  writeFileSync(path.join(out, 'package.json'), `${JSON.stringify(manifest, null, 2)}\n`);
  writeFileSync(
    path.join(out, 'README.md'),
    `# ${manifest.name}\n\nThe native engine of [HunterKai](${main.homepage}) for ${platform}` +
      `${os === 'linux' ? ` with glibc ${GLIBC_VERSION} or newer` : ''}. ` +
      'npm installs it with the `hunterkai` package; it is not meant to be used on its own.\n\n' +
      `Source code of this version: ${main.homepage}/tree/v${version}\n\n` +
      'Licence: AGPL-3.0-only (`LICENSE`). Licences of the libraries it contains: `THIRD-PARTY-NOTICES.txt`.\n',
  );
  return manifest;
}

/**
 * The packages of others that the CLI package needs, directly or not, as package-lock.json names
 * them: the folder of each in the packed package, such as `node_modules/zod`, to its name, version
 * and dependencies, its folder `from` in this repository, and the SHA-512 of its file on npm.
 */
export function bundledPackages(root = ROOT) {
  const { packages } = readJson(path.join(root, 'package-lock.json'));
  // Node.js takes a package from the nearest node_modules above the folder that asks for it.
  const nearest = (folder, name) => {
    const candidate = path.posix.join(folder, 'node_modules', name);
    if (packages[candidate] || folder === '.') return candidate;
    return nearest(path.posix.dirname(folder), name);
  };
  const bundle = new Map();
  const dependents = ['packages/hunterkai'];
  for (const dependent of dependents) {
    const { dependencies, optionalDependencies, peerDependencies = {}, peerDependenciesMeta = {} } = packages[dependent];
    const peers = Object.keys(peerDependencies).filter((name) => !peerDependenciesMeta[name]?.optional);
    for (const needed of [...Object.keys({ ...dependencies, ...optionalDependencies }), ...peers]) {
      const from = nearest(dependent, needed);
      const place = from.replace(/^packages\/hunterkai\//, '');
      if (bundle.has(place)) {
        const other = bundle.get(place).from;
        if (other !== from) throw new Error(`package-lock.json: ${other} and ${from} need the same folder of the CLI package`);
        continue;
      }
      if (!packages[from]) throw new Error(`package-lock.json has no ${needed}, which ${dependent} needs`);
      const { name = needed, version, resolved, integrity, dependencies: needs = {} } = packages[from];
      const address = `${REGISTRY}/${name}/-/${path.posix.basename(name)}-${version}.tgz`;
      if (resolved !== address) throw new Error(`package-lock.json: ${from} comes from ${resolved}, not from ${address}`);
      if (!/^sha512-[A-Za-z0-9+/]{86}==$/.test(integrity)) throw new Error(`package-lock.json: ${from} has no SHA-512`);
      bundle.set(place, { name, version, dependencies: needs, from, integrity });
      dependents.push(from);
    }
  }
  return bundle;
}

/** The files below a directory, with `/` between folders. */
const filesBelow = (dir) =>
  readdirSync(dir, { recursive: true, withFileTypes: true })
    .filter((entry) => entry.isFile())
    .map((entry) => path.relative(dir, path.join(entry.parentPath, entry.name)).split(path.sep).join('/'));

const isLicence = (file) => /^(licen[cs]e|copying|unlicense)([.-][^/]*)?$/i.test(file);

/**
 * Writes the published CLI package to `out`: the built package, the packages of others that it needs,
 * as `npm ci` installed them, and the name of every engine at its own version.
 */
export function mainPackage({ out, root = ROOT }) {
  const version = releaseVersion(root);
  const source = path.join(root, 'packages/hunterkai');
  const manifest = readJson(path.join(source, 'package.json'));
  rmSync(out, { recursive: true, force: true });
  mkdirSync(out, { recursive: true });
  for (const entry of manifest.files) cpSync(path.join(source, entry), path.join(out, entry), { recursive: true });
  // npm ci makes the command executable where an earlier build left one. The package must not differ.
  for (const command of Object.values(manifest.bin)) chmodSync(path.join(out, command), 0o755);
  delete manifest.scripts;
  delete manifest.devDependencies;
  // What npm unpacked where. It compared the file of each package with the SHA-512 before that.
  const installed = readJson(path.join(root, 'node_modules/.package-lock.json')).packages;
  for (const [place, needed] of bundledPackages(root)) {
    const spec = `${needed.name}@${needed.version}`;
    if (installed[needed.from]?.integrity !== needed.integrity) {
      throw new Error(`${needed.from} does not hold the ${spec} of package-lock.json: run npm ci --ignore-scripts`);
    }
    const folder = path.join(root, needed.from);
    // npm unpacks a bundle twice, which takes long where every file is checked for viruses. Half of
    // the files are for compilers and debuggers, and no program loads them.
    const isLoaded = (file) => file !== 'node_modules' && !/\.([cm]?ts|map)$/.test(file);
    cpSync(folder, path.join(out, place), { recursive: true, filter: (file) => isLoaded(path.relative(folder, file)) });
    if (readdirSync(folder).some(isLicence)) continue;
    const text = `scripts/third-party-texts/${needed.name.replace('/', '-')}-${needed.version}.txt`;
    if (!existsSync(path.join(root, text))) throw new Error(`${spec} has no licence text: add ${text}, from its repository at that version`);
    copyFileSync(path.join(root, text), path.join(out, place, 'LICENSE'));
  }
  manifest.bundleDependencies = Object.keys(manifest.dependencies);
  manifest.optionalDependencies = Object.fromEntries(Object.keys(PLATFORMS).map((p) => [packageName(p), version]));
  manifest.publishConfig = { access: 'public' };
  writeFileSync(path.join(out, 'package.json'), `${JSON.stringify(manifest, null, 2)}\n`);
  return manifest;
}

/** The regular files of a gzipped tar archive: path to mode and bytes. */
export function readArchive(bytes) {
  const tar = gunzipSync(bytes);
  const files = new Map();
  const text = (at, length) => tar.toString('utf8', at, at + length).replace(/\0.*$/s, '');
  for (let at = 0; at + 512 <= tar.length && tar[at] !== 0; ) {
    const size = Number.parseInt(text(at + 124, 12), 8);
    const type = String.fromCharCode(tar[at + 156]);
    const prefix = text(at + 345, 155);
    const name = prefix ? `${prefix}/${text(at, 100)}` : text(at, 100);
    if (type === '0' || type === '\0') {
      files.set(name, { mode: Number.parseInt(text(at + 100, 8), 8), bytes: tar.subarray(at + 512, at + 512 + size) });
    }
    at += 512 * (1 + Math.ceil(size / 512));
  }
  return files;
}

/** Packs files, a map from path to mode and bytes: the opposite of [`readArchive`]. */
export function writeArchive(files) {
  const blocks = [];
  for (const [name, { mode, bytes }] of files) {
    // The format has two fields for a path that is longer than 100 characters.
    const cut = name.length > 100 ? name.indexOf('/', name.length - 101) : -1;
    const header = Buffer.alloc(512);
    header.write(name.slice(cut + 1), 0, 100);
    header.write(mode.toString(8).padStart(7, '0'), 100);
    header.write(bytes.length.toString(8).padStart(11, '0'), 124);
    header.write(' '.repeat(8), 148);
    header.write('0', 156);
    header.write('ustar\0' + '00', 257);
    header.write(name.slice(0, Math.max(cut, 0)), 345, 155);
    header.write(`${header.reduce((sum, byte) => sum + byte, 0).toString(8).padStart(6, '0')}\0`, 148);
    blocks.push(header, bytes, Buffer.alloc(-bytes.length & 511));
  }
  return gzipSync(Buffer.concat([...blocks, Buffer.alloc(1024)]));
}

/**
 * Every reason why the `files` of the packed CLI package do not hold exactly the packages of others
 * that package-lock.json names, each with its licence. npm does not notice it: it installs a package
 * that lacks a part of its bundle without a message.
 */
function bundleProblems({ files, assembled, root }) {
  const manifest = JSON.parse(files.get('package/package.json')?.bytes.toString('utf8') ?? '{}');
  const problems = [];
  if (JSON.stringify(manifest.bundleDependencies) !== JSON.stringify(Object.keys(manifest.dependencies ?? {}))) {
    problems.push('the CLI package does not list exactly its dependencies in bundleDependencies');
  }
  const locked = bundledPackages(root);
  const packed = new Set();
  const licensed = new Set();
  for (const file of files.keys()) {
    // The longest part of the path that is the folder of a package, and what follows it.
    const [, folder, rest] = /^package\/((?:node_modules\/(?:@[^/]+\/)?[^/]+\/)+)(.*)$/.exec(file) ?? [];
    if (folder === undefined) continue;
    packed.add(folder.slice(0, -1));
    if (isLicence(rest)) licensed.add(folder.slice(0, -1));
  }
  for (const place of [...new Set([...locked.keys(), ...packed])].sort()) {
    const { name, version } = JSON.parse(files.get(`package/${place}/package.json`)?.bytes.toString('utf8') ?? '{}');
    const has = packed.has(place) ? `${name}@${version}` : 'nothing';
    const needs = locked.has(place) ? `${locked.get(place).name}@${locked.get(place).version}` : 'nothing';
    if (has !== needs) problems.push(`the CLI package has ${has} in ${place}, where package-lock.json has ${needs}`);
    else if (!licensed.has(place)) problems.push(`the CLI package has no licence text for ${has}`);
  }
  if (assembled === undefined || problems.length > 0) return problems;
  // npm pack applies the packing rules of every package in the bundle again, and leaves out what they
  // do not name, such as a change log.
  const leftOut = filesBelow(assembled).filter((file) => !files.has(`package/${file}`) && !file.endsWith('.md'));
  return leftOut.map((file) => `npm pack left out ${file}`);
}

/**
 * Every reason why the packed files in `dir` are not a complete release for `platforms`. `assembled`
 * is the directory that [`mainPackage`] wrote, where it is still there.
 */
export function releaseProblems({ dir, platforms, assembled, root = ROOT }) {
  const version = releaseVersion(root);
  const problems = [];
  const expect = (ok, what) => {
    if (!ok) problems.push(what);
  };
  const licence = readFileSync(path.join(root, 'LICENSE'), 'utf8');
  const expected = [packedFile.main(version)];
  for (const platform of platforms) expected.push(packedFile.engine(platform, version), packedFile.archive(platform, version));
  const present = readdirSync(dir);
  for (const file of expected) expect(present.includes(file), `${file} is missing`);
  for (const file of present) expect(expected.includes(file) || file === 'SHA256SUMS', `${file} is not a file of this release`);
  if (problems.length > 0) return problems;

  const sums = readFileSync(path.join(dir, 'SHA256SUMS'), 'utf8').trim().split('\n').sort().join('\n');
  const actual = expected.map((file) => `${sha256(readFileSync(path.join(dir, file)))}  ${file}`).sort().join('\n');
  expect(sums === actual, 'SHA256SUMS does not name exactly the files of this release with their digests');

  const main = readArchive(readFileSync(path.join(dir, packedFile.main(version))));
  const manifest = JSON.parse(main.get('package/package.json')?.bytes.toString('utf8') ?? '{}');
  expect(manifest.name === 'hunterkai' && manifest.version === version, `the CLI package is ${manifest.name}@${manifest.version}`);
  const engines = Object.fromEntries(Object.keys(PLATFORMS).map((p) => [packageName(p), version]));
  expect(
    JSON.stringify(manifest.optionalDependencies) === JSON.stringify(engines),
    'the CLI package does not list exactly the engines of this version in optionalDependencies',
  );
  expect(manifest.scripts === undefined, 'the CLI package has scripts');
  const maps = [...main.keys()].filter((file) => file.endsWith('.map') && !file.startsWith('package/node_modules/'));
  expect(maps.length === 0, 'the CLI package has source maps, whose sources it does not have');
  for (const file of ['dist/cli.js', 'README.md', 'LICENSE', 'prices.json']) {
    expect(main.has(`package/${file}`), `the CLI package has no ${file}`);
  }
  problems.push(...bundleProblems({ files: main, assembled, root }));

  for (const platform of platforms) {
    const file = engineFile(platform);
    const name = packedFile.engine(platform, version);
    const files = readArchive(readFileSync(path.join(dir, name)));
    const own = JSON.parse(files.get('package/package.json')?.bytes.toString('utf8') ?? '{}');
    expect(own.name === packageName(platform) && own.version === version, `${name} holds ${own.name}@${own.version}`);
    expect(`${own.os}-${own.cpu}` === platform, `${name} is for ${own.os}-${own.cpu}`);
    expect(!platform.startsWith('linux-') || `${own.libc}` === 'glibc', `${name} does not name its C library`);
    expect(own.scripts === undefined, `${name} has scripts`);
    expect(own.hunterkai?.engine === `bin/${file}`, `${name} names the engine ${own.hunterkai?.engine}`);
    const engine = files.get(`package/bin/${file}`);
    expect(engine !== undefined && sha256(engine.bytes) === own.hunterkai?.sha256, `${name}: the engine does not have the stated SHA-256`);
    expect(engine?.mode === 0o755, `${name}: the engine has mode ${engine?.mode.toString(8)}, not 755`);
    expect(files.get('package/LICENSE')?.bytes.toString('utf8') === licence, `${name} has no licence, or another one`);
    const notices = files.get('package/THIRD-PARTY-NOTICES.txt')?.bytes.toString('utf8') ?? '';
    expect(notices.includes(` ${PLATFORMS[platform].triple}\n`), `${name} has no third-party notices for its target`);

    const archive = readArchive(readFileSync(path.join(dir, packedFile.archive(platform, version))));
    const folder = `hunterkai-engine-${version}-${platform}`;
    const archived = archive.get(`${folder}/${file}`);
    expect(archived !== undefined && engine !== undefined && archived.bytes.equals(engine.bytes), `${folder}: another engine than in the package`);
    expect(archived?.mode === 0o755, `${folder}: the engine has mode ${archived?.mode.toString(8)}, not 755`);
    for (const text of ['LICENSE', 'THIRD-PARTY-NOTICES.txt']) {
      expect(archive.get(`${folder}/${text}`)?.bytes.equals(files.get(`package/${text}`)?.bytes ?? Buffer.alloc(0)), `${folder} has no ${text}`);
    }
  }
  return problems;
}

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
  const every = Object.keys(PLATFORMS);
  assert(choosePlatforms('all').join() === every.join() && choosePlatforms('').join() === every.join(), 'every platform by default');
  assert(choosePlatforms([...every].reverse().join(', ')).join() === every.join(), 'a list of platforms');
  assert(problem(() => choosePlatforms('linux-x46')), 'a misspelt platform is an error');
  const jobs = releaseJobs(every);
  const machines = new Set(every.map((name) => PLATFORMS[name].build));
  assert(jobs.builds.length === machines.size && jobs.tests.length === every.length, 'a build job for each machine, a test job for each platform');

  const elf = Buffer.alloc(64);
  elf.write('7f454c4602', 'hex');
  elf.writeUInt16LE(0xb7, 18);
  checkExecutable(elf, 'linux-arm64');
  assert(problem(() => checkExecutable(elf, 'linux-x64')), 'an engine of another machine is refused');
  assert(problem(() => checkExecutable(Buffer.from('MZ'), 'win32-x64')), 'a truncated engine is refused');

  const deep = `package/${'folder/'.repeat(20)}file.js`;
  const written = new Map([[deep, 0o644, 'x'], ['package/run', 0o755, 'y'.repeat(600)]].map(([name, mode, text]) => [name, { mode, bytes: Buffer.from(text) }]));
  const read = [...readArchive(writeArchive(written))].map(([name, { mode, bytes }]) => [name, { mode, bytes }]);
  assert(JSON.stringify(read) === JSON.stringify([...written]), 'an archive holds the files that were written into it');

  checkVersion();
  const sample = mkdtempSync(path.join(tmpdir(), 'release-packages-'));
  try {
    const write = (file, text) => {
      mkdirSync(path.dirname(path.join(sample, file)), { recursive: true });
      writeFileSync(path.join(sample, file), text);
    };
    write('Cargo.toml', '[workspace.package]\nversion = "1.2.4"\n');
    write('packages/hunterkai/package.json', '{"version":"1.2.4"}');
    write('package-lock.json', '{"packages":{"packages/hunterkai":{"version":"1.2.4"}}}');
    const documents = ['README.md', 'packages/hunterkai/README.md', 'docs/guides/setup.md'];
    const current = 'Install a version, hunterkai@latest or hunterkai@<version>:\nnpm install hunterkai@1.2.4. Done.\n';
    for (const file of documents) write(file, current);
    assert(checkVersion('v1.2.4', sample) === '1.2.4', 'the version of the manifests, the tag and the documents');
    assert(problem(() => checkVersion('v1.2.3', sample)), 'a tag of another version is an error');
    for (const file of documents) {
      write(file, 'Install:\nnpm install hunterkai@1.2.3 @hunterkai/engine-linux-x64@1.2.5-beta.1\n');
      const places = [`${file}:2: hunterkai@1.2.3`, `${file}:2: @hunterkai/engine-linux-x64@1.2.5-beta.1`];
      assert(problem(() => checkVersion('v1.2.4', sample)).endsWith(`:\n  ${places.join('\n  ')}`), `another version in ${file} is an error`);
      write(file, current);
    }

    // A package of others with the two that it brings, one of which needs the other. A development
    // tool that they can do without has both in other versions.
    const entry = (name, version, more) => {
      const resolved = `${REGISTRY}/${name}/-/${path.posix.basename(name)}-${version}.tgz`;
      return { version, resolved, integrity: `sha512-${'0'.repeat(86)}==`, ...more };
    };
    const direct = 'node_modules/direct';
    const indirect = `${direct}/node_modules/indirect`;
    const peer = `${direct}/node_modules/@group/peer`;
    const lock = {
      'packages/hunterkai': { version: '1.2.4', dependencies: { direct: '1.0.0' }, devDependencies: { tool: '1.0.0' } },
      [direct]: entry('direct', '1.0.0', { dependencies: { indirect: '^2.0.0' } }),
      [indirect]: entry('indirect', '2.0.1', {
        peerDependencies: { '@group/peer': '^1.0.0', tool: '^1.0.0' },
        peerDependenciesMeta: { tool: { optional: true } },
      }),
      [peer]: entry('@group/peer', '1.0.0'),
      'node_modules/indirect': entry('indirect', '3.0.0', { dev: true }),
      'node_modules/@group/peer': entry('@group/peer', '2.0.0', { dev: true }),
      'node_modules/tool': entry('tool', '1.0.0', { dev: true, dependencies: { indirect: '^3.0.0', '@group/peer': '^2.0.0' } }),
    };
    const json = JSON.stringify;
    const own = ['LICENSE', 'README.md', 'dist/cli.js', 'prices.json'];
    const manifest = {
      name: 'hunterkai',
      version: '1.2.4',
      repository: { url: 'https://repository.example/tool' },
      bin: { hunterkai: 'dist/cli.js' },
      files: ['LICENSE', 'README.md', 'dist/', 'prices.json'],
      dependencies: { direct: '1.0.0' },
    };
    write('packages/hunterkai/package.json', json(manifest));
    for (const file of own) write(`packages/hunterkai/${file}`, '');
    for (const folder of Object.keys(lock).slice(1)) {
      write(`${folder}/package.json`, json({ name: folder.split('node_modules/').at(-1), version: lock[folder].version }));
      write(`${folder}/index.js`, '');
    }
    for (const folder of [direct, peer]) write(`${folder}/LICENSE`, 'Its own licence.\n');
    write(`${direct}/CHANGELOG.md`, 'What changed.\n');
    for (const file of ['index.d.ts', 'index.js.map', 'source/index.ts', 'node_modules/.bin/indirect']) write(`${direct}/${file}`, '');
    write('scripts/third-party-texts/indirect-2.0.1.txt', 'The licence in its repository.\n');
    /** Assembles the package, after `change` was made to the lock file, from what npm `installed`. */
    const assembled = path.join(sample, 'assembled');
    const assemble = (change = () => {}, installed = lock) => {
      const packages = structuredClone(lock);
      change(packages);
      write('package-lock.json', json({ packages }));
      write('node_modules/.package-lock.json', json({ packages: installed }));
      mainPackage({ out: assembled, root: sample });
    };
    assemble();
    const holds = [direct, indirect, peer].flatMap((folder) => ['LICENSE', 'index.js', 'package.json'].map((file) => `${folder}/${file}`));
    const expected = ['package.json', ...own, `${direct}/CHANGELOG.md`, ...holds].sort();
    assert(filesBelow(assembled).sort().join() === expected.join(), 'the package holds what the CLI needs, and nothing for development');

    // A release of it with the engine of one platform.
    const platform = 'linux-arm64';
    write('LICENSE', 'Our licence.\n');
    write('engine', elf);
    write('notices.txt', `Licences for ${PLATFORMS[platform].triple}\n`);
    const [engine, notices, out] = ['engine', 'notices.txt', 'engine-package'].map((file) => path.join(sample, file));
    enginePackage({ platform, engine, notices, out, root: sample });
    /** The files of an assembled package as npm packs them. */
    const packed = (dir) => {
      const file = (name) => ({ mode: name.startsWith('bin/') ? 0o755 : 0o644, bytes: readFileSync(path.join(dir, name)) });
      return new Map(filesBelow(dir).sort().map((name) => [`package/${name}`, file(name)]));
    };
    const folder = `hunterkai-engine-1.2.4-${platform}`;
    const archived = new Map([...packed(out)].map(([name, file]) => [`${folder}/${path.posix.basename(name)}`, file]));
    const release = path.join(sample, 'release');
    /** Packs the release, after `change` was made to the files of the CLI package. */
    const pack = (change) => {
      const files = packed(assembled);
      change(files);
      const contents = [
        [packedFile.main('1.2.4'), files],
        [packedFile.engine(platform, '1.2.4'), packed(out)],
        [packedFile.archive(platform, '1.2.4'), archived],
      ];
      const archives = contents.map(([name, held]) => [name, writeArchive(held)]);
      for (const [name, bytes] of archives) write(`release/${name}`, bytes);
      write('release/SHA256SUMS', archives.map(([name, bytes]) => `${sha256(bytes)}  ${name}\n`).join(''));
    };
    const without = (start) => (files) => {
      for (const file of [...files.keys()]) if (file.startsWith(`package/${start}`)) files.delete(file);
    };
    const put = (file, value) => (files) => files.set(`package/${file}`, { mode: 0o644, bytes: Buffer.from(json(value)) });
    const declared = readJson(path.join(assembled, 'package.json'));
    for (const [what, change, ...found] of [
      ['a complete package', () => {}],
      ['one without a change log', without(`${direct}/CHANGELOG.md`)],
      ['one without its bundle', without('node_modules/'), `has nothing in ${direct}`, `has nothing in ${indirect}`],
      ['one without an indirect package', without(`${indirect}/`), `has nothing in ${indirect}, where package-lock.json has indirect@2.0.1`],
      ['a newer version', put(`${indirect}/package.json`, { name: 'indirect', version: '2.0.2' }), `has indirect@2.0.2 in ${indirect}`],
      ['a package too many', put('node_modules/tool/package.json', { name: 'tool', version: '1.0.0' }), 'has tool@1.0.0 in node_modules/tool'],
      ['a bundle that is not declared', put('package.json', { ...declared, bundleDependencies: undefined }), 'bundleDependencies'],
      ['a dependency outside the bundle', put('package.json', { ...declared, dependencies: { direct: '1.0.0', other: '1.0.0' } }), 'bundleDependencies'],
      ['a missing licence text', without(`${indirect}/LICENSE`), 'no licence text for indirect@2.0.1'],
      ['a missing program file', without(`${indirect}/index.js`), `npm pack left out ${indirect}/index.js`],
    ]) {
      pack(change);
      const problems = releaseProblems({ dir: release, platforms: [platform], assembled, root: sample }).join('\n');
      assert(found.length === 0 ? problems === '' : found.every((text) => problems.includes(text)), `${what}: ${problems || 'no problem'}`);
    }
    // The command itself, on a release that only a comparison with the assembled package finds incomplete.
    pack(without(`${indirect}/index.js`));
    const refusal = problem(() => main(['check', '--packages', release, '--platforms', platform, '--assembled', assembled], sample));
    assert(refusal === `the packed files are not a release:\n  npm pack left out ${indirect}/index.js`, `the command check: ${refusal || 'no error'}`);

    for (const [what, found, change, installed] of [
      ['a package without a SHA-512', `${indirect} has no SHA-512`, (l) => delete l[indirect].integrity],
      ['one with an older checksum', `${indirect} has no SHA-512`, (l) => (l[indirect].integrity = 'sha1-2jmj7l5rSw0yVb/vlWAYkK/YBwk=')],
      ['one from another host', `${indirect} comes from https://`, (l) => (l[indirect].resolved = 'https://registry.example/indirect/-/indirect-2.0.1.tgz')],
      ["another package's file", `${indirect} comes from https://`, (l) => (l[indirect].resolved = lock[direct].resolved)],
      ['a dependency that is not locked', 'has no direct', (l) => delete l[direct]],
      ['two versions for one folder', 'need the same folder', (l) => {
        l['packages/hunterkai'].dependencies = { indirect: '2.0.1', tool: '1.0.0' };
        l['packages/hunterkai/node_modules/indirect'] = l[indirect];
      }],
      ['another version in node_modules', 'run npm ci', undefined, { ...lock, [indirect]: { ...lock[indirect], integrity: `sha512-${'1'.repeat(86)}==` } }],
    ]) {
      const message = problem(() => assemble(change, installed));
      assert(message.includes(found), `${what}: ${message || 'no error'}`);
    }
    rmSync(path.join(sample, 'scripts/third-party-texts/indirect-2.0.1.txt'));
    assert(problem(() => assemble()).includes('has no licence text'), 'a package without a licence text is an error');
  } finally {
    rmSync(sample, { recursive: true, force: true });
  }
  // The lock file of this repository: a change that a release could not pack fails before that.
  assert(bundledPackages().size > 0, 'the packages of others in package-lock.json');
  console.log('release-packages: self-test passed');
}

/** Runs a command of the list at the top of this file on the repository at `root`. */
function main(argv, root = ROOT) {
  const [command, ...rest] = argv;
  const option = (name) => {
    const i = rest.indexOf(`--${name}`);
    if (i < 0 || rest[i + 1] === undefined) throw new Error(`--${name} is required`);
    return rest[i + 1];
  };
  switch (command) {
    case 'check-version':
      console.log(checkVersion(rest[0], root));
      break;
    case 'platforms': {
      const chosen = choosePlatforms(rest.join(' '));
      const jobs = releaseJobs(chosen);
      // One line for each output of the workflow's first job.
      console.log(`glibc=${GLIBC_VERSION}\nplatforms=${chosen.join(' ')}\nbuilds=${JSON.stringify(jobs.builds)}\ntests=${JSON.stringify(jobs.tests)}`);
      break;
    }
    case 'engine': {
      const m = enginePackage({ platform: option('platform'), engine: option('engine'), notices: option('notices'), out: option('out'), root });
      console.log(`${m.name}@${m.version} ${m.hunterkai.sha256}`);
      break;
    }
    case 'main': {
      const m = mainPackage({ out: option('out'), root });
      console.log(`${m.name}@${m.version}`);
      break;
    }
    case 'check': {
      const platforms = choosePlatforms(option('platforms'));
      const assembled = rest.includes('--assembled') ? option('assembled') : undefined;
      const problems = releaseProblems({ dir: option('packages'), platforms, assembled, root });
      if (problems.length > 0) throw new Error(`the packed files are not a release:\n  ${problems.join('\n  ')}`);
      console.log(`hunterkai ${releaseVersion(root)} and the engines for ${platforms.join(', ')} are complete`);
      break;
    }
    case '--self-test':
      selfTest();
      break;
    default:
      throw new Error('usage: release-packages.mjs check-version | platforms | engine | main | check | --self-test');
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    main(process.argv.slice(2));
  } catch (error) {
    console.error(`release-packages: ${error.message}`);
    process.exitCode = 1;
  }
}

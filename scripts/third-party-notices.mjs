#!/usr/bin/env node
// Writes the third-party notices that travel with one engine file: the licence texts of every
// crate the engine is built from for one build target, and of the Rust standard library.
//
// Usage: node scripts/third-party-notices.mjs --target <rust triple> --out <file>
//        node scripts/third-party-notices.mjs --self-test
//
// The crates come from `cargo metadata` for the target, and their texts from the downloaded crate
// sources, wherever in a crate they lie (some crates carry code of others). A crate that ships no
// text needs one in scripts/third-party-texts/<name>-<version>.txt, copied from its repository at
// that version.
//
// What the engine contains of the standard library comes from the toolchain that builds it. Its
// library files for the target name the crates, and the library's source (the component rust-src)
// has their versions and texts. The page the toolchain ships about the library's licences
// (share/doc/rust/COPYRIGHT-library.html) says who wrote the library's own files. It is not used
// for the crates: it leaves some of them out and lists others without a text.
//
// A crate without a text is an error, in the standard library too.

import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const TEXTS = path.join(ROOT, 'scripts', 'third-party-texts');
const LICENCE_FILE = /^(licen[cs]e|copying|copyright|notice|unlicense)/i;
const MAX_DEPTH = 6;
const RULE = '='.repeat(80);

const normal = (text) => text.replace(/\r\n/g, '\n').replace(/[ \t]+$/gm, '').trim();

/** Every licence file of a crate's source directory, in a stable order. */
function licenceFiles(dir, depth = 0) {
  const found = [];
  for (const entry of readdirSync(dir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1))) {
    const file = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (depth < MAX_DEPTH) found.push(...licenceFiles(file, depth + 1));
    } else if (LICENCE_FILE.test(entry.name)) {
      found.push(file);
    }
  }
  return found;
}

/** The third-party crates the engine is built from: its normal dependencies, transitively. */
export function linkedCrates(metadata, rootName = 'hunterkai-engine') {
  const packages = new Map(metadata.packages.map((p) => [p.id, p]));
  const nodes = new Map(metadata.resolve.nodes.map((n) => [n.id, n]));
  const root = metadata.packages.find((p) => p.name === rootName);
  if (!root) throw new Error(`cargo metadata does not list ${rootName}`);
  const seen = new Set();
  const stack = [root.id];
  while (stack.length > 0) {
    const id = stack.pop();
    if (seen.has(id)) continue;
    seen.add(id);
    for (const dep of nodes.get(id).deps) {
      if (dep.dep_kinds.some((k) => k.kind === null)) stack.push(dep.pkg);
    }
  }
  return [...seen]
    .map((id) => packages.get(id))
    .filter((p) => p.source !== null)
    .sort((a, b) => (`${a.name} ${a.version}` < `${b.name} ${b.version}` ? -1 : 1));
}

function unescapeHtml(text) {
  const named = { lt: '<', gt: '>', amp: '&', quot: '"', apos: "'" };
  return text.replace(/&(?:#(\d{1,7})|#x([0-9a-f]{1,6})|(lt|gt|amp|quot|apos));/gi, (_, dec, hex, name) =>
    name ? named[name.toLowerCase()] : String.fromCodePoint(dec ? Number(dec) : Number.parseInt(hex, 16)),
  );
}

/** Who wrote the standard library's own files, and their licences, from the page the toolchain ships. */
export function standardLibraryFiles(html) {
  const split = html.indexOf('id="out-of-tree-dependencies"');
  if (split < 0) throw new Error('the standard library page has no list of dependencies');
  const plain = (s) => unescapeHtml(s.replace(/<[^>]+>/g, '')).replace(/\s+/g, ' ').trim();
  const own = [];
  for (const block of html.slice(0, split).split('<b>File/Directory:</b>').slice(1)) {
    const file = plain(block.slice(0, block.indexOf('</p>')));
    const licence = /<b>License:<\/b>(.*?)<\/p>/s.exec(block)?.[1];
    if (!file || !licence) throw new Error('the standard library page lists a file without a licence');
    const holders = [...block.matchAll(/<b>Copyright:<\/b>(.*?)<\/p>/gs)].map((m) => plain(m[1]));
    own.push({ file, licence: plain(licence), holders });
  }
  if (own.length === 0) throw new Error('the standard library page could not be read');
  return own;
}

/**
 * The third-party crates a program can contain of the standard library: those among its library
 * `files` for a target, with their version and directory in `source`, the library's source.
 */
export function standardLibraryCrates(files, source) {
  const locked = readFileSync(path.join(source, 'Cargo.lock'), 'utf8')
    .split('[[package]]')
    .slice(1)
    .map((entry) => {
      const value = (key) => new RegExp(`^${key} = "(.*)"`, 'm').exec(entry)?.[1];
      return { name: value('name'), version: value('version'), own: value('source') === undefined };
    });
  const libraries = files.filter((file) => file.endsWith('.rlib')).sort();
  if (libraries.length === 0) throw new Error('the standard library has no library file for the target');
  return libraries.flatMap((file) => {
    const name = /^lib(\w+)-[0-9a-f]+\.rlib$/.exec(file)?.[1];
    const crates = locked.filter((crate) => crate.name.replaceAll('-', '_') === name);
    if (crates.length === 0) throw new Error(`the source of the standard library has no crate for ${file}`);
    return crates.filter((c) => !c.own).map((c) => ({ ...c, dir: path.join(source, 'vendor', `${c.name}-${c.version}`) }));
  });
}

/** Collects texts once each, with everything that carries them, and what lacks a text. */
class Texts {
  #owners = new Map();
  missing = [];

  add(owner, text) {
    const key = normal(text);
    if (key === '') throw new Error(`${owner} has an empty licence text`);
    if (!this.#owners.has(key)) this.#owners.set(key, new Set());
    this.#owners.get(key).add(owner);
  }

  addFile(owner, file) {
    if (existsSync(file)) this.add(owner, readFileSync(file, 'utf8'));
    else this.missing.push(`${owner}: ${file} does not exist`);
  }

  /** Adds the texts in a crate's source directory or, when it has none, the one kept here. */
  addCrate(owner, { name, version, dir }) {
    const files = licenceFiles(dir);
    if (files.length === 0) files.push(path.join(TEXTS, `${name}-${version}.txt`));
    for (const file of files) this.addFile(owner, file);
  }

  get size() {
    return this.#owners.size;
  }

  render() {
    return [...this.#owners].map(([text, owners]) => `\n${RULE}\n${[...owners].join(', ')}\n${RULE}\n\n${text}\n`).join('');
  }
}

function build(target) {
  const texts = new Texts();
  const metadata = JSON.parse(
    execFileSync('cargo', ['metadata', '--locked', '--format-version', '1', '--filter-platform', target], {
      cwd: ROOT,
      maxBuffer: 1 << 28,
    }),
  );
  const crates = linkedCrates(metadata);
  for (const c of crates) texts.addCrate(`${c.name} ${c.version}`, { ...c, dir: path.dirname(c.manifest_path) });

  // The toolchain that builds here is the one rust-toolchain.toml pins.
  const rustc = (...args) => execFileSync('rustc', args, { cwd: ROOT, encoding: 'utf8' }).trim();
  const sysroot = rustc('--print', 'sysroot');
  const source = path.join(sysroot, 'lib', 'rustlib', 'src', 'rust', 'library');
  const files = rustc('--print', 'target-libdir', '--target', target);
  for (const [dir, command] of [[source, 'component add rust-src'], [files, `target add ${target}`]]) {
    if (!existsSync(dir)) throw new Error(`${dir} does not exist: run "rustup ${command}"`);
  }
  const docs = path.join(sysroot, 'share', 'doc', 'rust');
  const own = standardLibraryFiles(readFileSync(path.join(docs, 'COPYRIGHT-library.html'), 'utf8'));
  const standard = 'the Rust standard library';
  for (const licence of ['MIT', 'Apache-2.0', 'Unicode-3.0']) texts.addFile(standard, path.join(docs, 'licenses', `${licence}.txt`));
  // Parts of its own tree come with texts of their own, such as the compiler's built-in functions.
  for (const entry of readdirSync(source, { withFileTypes: true })) {
    if (!entry.isDirectory() || entry.name === 'vendor') continue;
    for (const file of licenceFiles(path.join(source, entry.name))) texts.addFile(standard, file);
  }
  const libraryCrates = standardLibraryCrates(readdirSync(files), source);
  for (const c of libraryCrates) texts.addCrate(`${c.name} ${c.version} (standard library)`, c);

  let out = `Third-party notices of the HunterKai engine for ${target}\n\n`;
  out += `The engine is built from the following ${crates.length} third-party crates:\n\n`;
  for (const c of crates) out += `  ${c.name} ${c.version}  ${c.license ?? 'see its licence file'}  ${c.repository ?? ''}`.trimEnd() + '\n';
  out += `\nIt contains the Rust standard library of ${rustc('--version')}:\n\n`;
  for (const o of own) out += `  ${o.file}  ${o.licence}  ${o.holders.join('; ')}`.trimEnd() + '\n';
  out += `\nThat library is built with the following ${libraryCrates.length} third-party crates:\n\n`;
  for (const c of libraryCrates) {
    const licence = /^license = "(.*)"/m.exec(readFileSync(path.join(c.dir, 'Cargo.toml'), 'utf8'))?.[1];
    out += `  ${c.name} ${c.version}  ${licence ?? 'see its licence file'}\n`;
  }
  out += '\nThe licence texts follow, each once, under the names of what carries it.\n';
  out += texts.render();
  return { out, crates: crates.length, libraryCrates: libraryCrates.length, texts: texts.size, missing: texts.missing };
}

function selfTest() {
  const assert = (ok, what) => {
    if (!ok) throw new Error(`self-test: ${what}`);
  };
  const fails = (action) => {
    try {
      action();
      return false;
    } catch {
      return true;
    }
  };
  const page =
    '<h2 id="in-tree-files">In-tree files</h2><p><b>File/Directory:</b> <code>.</code></p>' +
    '<p><b>License:</b> MIT</p><p><b>Copyright:</b> The &#34;Authors&#34; &lt;a&gt; &amp;lt;</p>' +
    '<h2 id="out-of-tree-dependencies">Out</h2>';
  const [own] = standardLibraryFiles(page);
  assert(own.file === '.' && own.licence === 'MIT' && own.holders[0] === 'The "Authors" <a> &lt;', 'own files, unescaped once');
  for (const broken of ['', '<h2 id="out-of-tree-dependencies">', page.replace('License', 'Terms')]) {
    assert(fails(() => standardLibraryFiles(broken)), 'an unreadable page is an error');
  }

  const source = mkdtempSync(path.join(tmpdir(), 'standard-library-'));
  try {
    const external = ['one-text', 'no-text', 'other-platform'];
    const entry = (name, from = '') => `[[package]]\nname = "${name}"\nversion = "1.0.0"\n${from}\n`;
    const lock = entry('std') + external.map((name) => entry(name, 'source = "registry"\n')).join('');
    writeFileSync(path.join(source, 'Cargo.lock'), `version = 4\n\n${lock}`);
    for (const name of external) mkdirSync(path.join(source, 'vendor', `${name}-1.0.0`), { recursive: true });
    writeFileSync(path.join(source, 'vendor', 'one-text-1.0.0', 'LICENSE'), 'A text');
    const crates = standardLibraryCrates(['libstd-0a.rlib', 'libone_text-1b.rlib', 'libno_text-2c.rlib', 'libstd-0a.so'], source);
    assert(crates.map((c) => `${c.name} ${c.version}`).join() === 'no-text 1.0.0,one-text 1.0.0', 'the crates of the library files');
    const texts = new Texts();
    for (const crate of crates) texts.addCrate(crate.name, crate);
    assert(texts.size === 1 && texts.missing.length === 1 && texts.missing[0].startsWith('no-text: '), 'a crate without a text is missing one');
    for (const files of [[], ['libother-0a.rlib'], ['libstd.rlib']]) {
      assert(fails(() => standardLibraryCrates(files, source)), 'a library file that is not in the source is an error');
    }
  } finally {
    rmSync(source, { recursive: true, force: true });
  }

  const dep = (pkg, kind) => ({ pkg, dep_kinds: [{ kind }] });
  const crate = (id, source = 'registry') => ({ id, name: id, version: '1.0.0', source });
  const linked = linkedCrates({
    packages: [crate('hunterkai-engine', null), crate('b'), crate('a'), crate('dev'), crate('build')],
    resolve: {
      nodes: [
        { id: 'hunterkai-engine', deps: [dep('b', null), dep('dev', 'dev'), dep('build', 'build')] },
        { id: 'b', deps: [dep('a', null)] },
        { id: 'a', deps: [dep('b', null)] },
        { id: 'dev', deps: [] },
        { id: 'build', deps: [] },
      ],
    },
  });
  assert(linked.map((c) => c.name).join() === 'a,b', 'only normal dependencies are linked');
  console.log('third-party-notices: self-test passed');
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  const option = (name) => {
    const i = args.indexOf(`--${name}`);
    if (i < 0 || args[i + 1] === undefined) throw new Error(`--${name} is required`);
    return args[i + 1];
  };
  try {
    if (args.includes('--self-test')) {
      selfTest();
    } else {
      const { out, crates, libraryCrates, texts, missing } = build(option('target'));
      if (missing.length > 0) throw new Error(`licence texts are missing:\n  ${missing.join('\n  ')}`);
      writeFileSync(option('out'), out);
      console.log(`${option('target')}: ${crates} crates and ${libraryCrates} of the standard library, ${texts} licence texts, ${Buffer.byteLength(out)} bytes`);
    }
  } catch (error) {
    console.error(`third-party-notices: ${error.message}`);
    process.exitCode = 1;
  }
}

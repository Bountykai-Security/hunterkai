#!/usr/bin/env node
// Repository rules guard (see AGENTS.md). Fails when:
//   1. a container file (Dockerfile, compose) appears outside the test fixtures;
//   2. a local-only file (scan output, the local term list) is tracked;
//   3. a path or a text file matches an entry of the local term list, when there is one.
//
// The local term list, .hunterkai-local/deny-terms.txt, is optional and ignored by Git. With it you
// can keep the names of your own projects out of a change. A checkout without it runs checks 1 and 2
// only. The result line says so, and names each section of a list that has
// no entries, because nothing was checked for it. The format, one entry per line:
//   # a comment
//   [private names]      names that must not appear (also the section of lines before any header)
//   [product names]      names of other products (AGENTS.md, "Our own work only")
//   [text patterns]      regular expressions checked against file contents
//   [path patterns]      regular expressions checked against paths, ignoring case
// A name matches the same words in a row, or the same letters written as one word.
// Usage: node scripts/check-repo-rules.mjs [--self-test]

import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const TERMS_FILE = '.hunterkai-local/deny-terms.txt';
const MAX_BYTES = 4 * 1024 * 1024;

const CONTAINER_FILES = /(^|\/)(Dockerfile(\.[^/]*)?|[^/]*\.Dockerfile|docker-compose[^/]*\.ya?ml|compose\.ya?ml|\.dockerignore)$/i;
const LOCAL_ONLY_FILES = /^(\.hunterkai-local|hunterkai-out|scan-out)\//i;

const PRIVATE_NAME = 'contains a private name from the local term list';
const PRODUCT_NAME = 'names another product (AGENTS.md, "Our own work only")';
const PRIVATE_TEXT = 'matches a text pattern of the local term list';
const PRIVATE_PATH = 'path matches a path pattern of the local term list';

/** The words of a text: runs of ASCII letters and digits, in lower case. */
function wordsOf(text) {
  return text.toLowerCase().match(/[a-z0-9]+/g) || [];
}

/**
 * Keys of a name: "<words>:<letters and digits>". A name of N words matches N consecutive words,
 * or the same letters written as one word (camelCase or joined); a one-word name matches only a
 * single word, so ordinary phrases that happen to share its letters do not match.
 */
function nameKeys(name) {
  const words = wordsOf(name);
  if (words.length === 0) return [];
  const joined = words.join('');
  return words.length > 1 ? [`1:${joined}`, `${words.length}:${joined}`] : [`1:${joined}`];
}

/** Read the text of a term list. An unknown section or a broken pattern is an error. */
function parseTerms(text) {
  const terms = {
    privateNames: new Set(),
    productNames: new Set(),
    textPatterns: [],
    pathPatterns: [],
  };
  const sections = {
    '[private names]': (line) => nameKeys(line).forEach((key) => terms.privateNames.add(key)),
    '[product names]': (line) => nameKeys(line).forEach((key) => terms.productNames.add(key)),
    '[text patterns]': (line) => terms.textPatterns.push(new RegExp(line)),
    '[path patterns]': (line) => terms.pathPatterns.push(new RegExp(line, 'i')),
  };
  let section = '[private names]';
  const entries = Object.fromEntries(Object.keys(sections).map((name) => [name, 0]));
  text.split(/\r?\n/).forEach((raw, index) => {
    const line = raw.trim();
    if (!line || line.startsWith('#')) return;
    if (Object.hasOwn(sections, line)) {
      section = line;
      return;
    }
    if (/^\[[a-z ]+\]$/i.test(line)) {
      throw new Error(`${TERMS_FILE}:${index + 1}: unknown section`);
    }
    try {
      sections[section](line);
    } catch {
      throw new Error(`${TERMS_FILE}:${index + 1}: not a regular expression`);
    }
    entries[section] += 1;
  });
  return { ...terms, entries };
}

/** The checkout's term list, or null when it has none. */
function loadTerms() {
  const file = join(ROOT, TERMS_FILE);
  return existsSync(file) ? parseTerms(readFileSync(file, 'utf8')) : null;
}

function listFiles() {
  try {
    const out = execFileSync('git', ['ls-files', '-z', '--cached', '--others', '--exclude-standard'], {
      cwd: ROOT,
      encoding: 'utf8',
      env: { PATH: process.env.PATH, GIT_CONFIG_NOSYSTEM: '1' },
      maxBuffer: 256 * 1024 * 1024,
    });
    return out.split('\0').filter(Boolean);
  } catch {
    const ignored = new Set(['.git', 'target', 'node_modules', '.hunterkai-local', 'hunterkai-out', 'scan-out']);
    const files = [];
    const walk = (dir) => {
      for (const name of readdirSync(dir)) {
        if (ignored.has(name)) continue;
        const full = join(dir, name);
        const st = statSync(full);
        if (st.isDirectory()) walk(full);
        else files.push(relative(ROOT, full).split(sep).join('/'));
      }
    };
    walk(ROOT);
    return files;
  }
}

/** Which name lists a text hits. */
function nameHits(text, terms) {
  const lists = [
    [terms.privateNames, PRIVATE_NAME],
    [terms.productNames, PRODUCT_NAME],
  ];
  const keys = lists.flatMap(([names]) => [...names]);
  const mostWords = Math.max(0, ...keys.map((key) => Number.parseInt(key, 10)));
  const words = wordsOf(text);
  const hits = new Set();
  for (let i = 0; i < words.length && hits.size < lists.length; i++) {
    let joined = '';
    for (let n = 0; n < mostWords && i + n < words.length; n++) {
      joined += words[i + n];
      for (const [names, why] of lists) {
        if (names.has(`${n + 1}:${joined}`)) hits.add(why);
      }
    }
  }
  return lists.map(([, why]) => why).filter((why) => hits.has(why));
}

/** The problems of a file's contents. Never quotes the term that matched. */
function checkText(text, terms) {
  const hits = nameHits(text, terms);
  if (terms.textPatterns.some((pattern) => pattern.test(text))) hits.push(PRIVATE_TEXT);
  return hits;
}

/** The problems of a path. */
function checkPath(file, terms) {
  const hits = [];
  if (CONTAINER_FILES.test(file) && !file.startsWith('tests/fixtures/')) {
    hits.push('container files belong only in tests/fixtures');
  }
  if (LOCAL_ONLY_FILES.test(file)) hits.push('local-only files are never committed');
  if (terms) {
    hits.push(...nameHits(file, terms).map((why) => `path ${why}`));
    if (terms.pathPatterns.some((pattern) => pattern.test(file))) hits.push(PRIVATE_PATH);
  }
  return hits;
}

/** The line printed when nothing was found: what the local list held, and what it did not cover. */
function passLine(terms) {
  if (!terms) return 'check-repo-rules: ok (paths only: no local term list)';
  const sections = Object.entries(terms.entries);
  const empty = sections.filter(([, count]) => count === 0).map(([name]) => name);
  if (empty.length) {
    return `check-repo-rules: ok, but INCOMPLETE: ${TERMS_FILE} has no entries under ${empty.join(', ')}, so nothing was checked for them`;
  }
  return `check-repo-rules: ok (local term list: ${sections.map(([name, count]) => `${count} ${name}`).join(', ')})`;
}

function main() {
  const terms = loadTerms();
  const problems = [];
  for (const file of listFiles()) {
    for (const hit of checkPath(file, terms)) problems.push(`${file}: ${hit}`);
    if (!terms) continue;
    let bytes;
    try {
      const full = join(ROOT, file);
      const st = statSync(full);
      if (!st.isFile() || st.size > MAX_BYTES) continue;
      bytes = readFileSync(full);
    } catch {
      continue;
    }
    if (bytes.includes(0)) continue; // binary
    for (const hit of checkText(bytes.toString('utf8'), terms)) problems.push(`${file}: ${hit}`);
  }
  if (problems.length) {
    console.error(`check-repo-rules: ${problems.length} problem(s)`);
    for (const problem of problems) console.error(`  - ${problem}`);
    process.exit(1);
  }
  console.log(passLine(terms));
}

function selfTest() {
  const terms = parseTerms(
    [
      '# names before any header are private',
      'Example Target',
      '[product names]',
      'Sample Scanner Pro',
      'Deepscan',
      '[text patterns]',
      String.raw`\bNOTE-\d{1,2}\b`,
      '[path patterns]',
      '^drafts/',
    ].join('\n'),
  );
  const none = parseTerms('');
  const texts = [
    ['const x = 1;', []],
    ['see NOTE-30 for details', [PRIVATE_TEXT]],
    ['note-30 in lower case', []],
    ['plain text about sql injection', []],
    ['fn example_target() {}', [PRIVATE_NAME]],
    ['// tuned for the ExampleTarget app', [PRIVATE_NAME]],
    ['compare with sample-scanner pro output', [PRODUCT_NAME]],
    ['a sample scanner is fine', []],
    ['DeepScan found it', [PRODUCT_NAME]],
    ['a deep scan of deeply nested code', []],
    ['works on ExampleTarget and SampleScannerPro', [PRIVATE_NAME, PRODUCT_NAME]],
  ];
  const paths = [
    ['src/main.rs', 0],
    ['Dockerfile', 1],
    ['deploy/docker-compose.yml', 1],
    ['tests/fixtures/config/Dockerfile', 0],
    ['scan-out/report.json', 1],
    ['.hunterkai-local/deny-terms.txt', 1],
    ['docs/example-target.md', 1],
    ['Drafts/outline.md', 1],
    ['docs/drafts/outline.md', 0],
  ];
  const failures = [];
  const expect = (what, got, want) => {
    if (JSON.stringify(got) !== JSON.stringify(want)) {
      failures.push(`${what}: got ${JSON.stringify(got)}, want ${JSON.stringify(want)}`);
    }
  };
  for (const [text, want] of texts) expect(JSON.stringify(text), checkText(text, terms), want);
  for (const [path, want] of paths) expect(path, checkPath(path, terms).length, want);
  expect('an empty list matches nothing', checkText('ExampleTarget NOTE-30', none), []);
  expect('a path without a list', checkPath('docs/example-target.md', null), []);
  expect(
    'the result line counts each section',
    passLine(terms),
    'check-repo-rules: ok (local term list: 1 [private names], 2 [product names], 1 [text patterns], 1 [path patterns])',
  );
  const unchecked = (line) => ['[private names]', '[product names]', '[text patterns]', '[path patterns]'].filter((name) => line.includes(name));
  const withoutHeaders = passLine(parseTerms('Example Target'));
  expect('a list without headers is incomplete', withoutHeaders.includes('INCOMPLETE'), true);
  expect('it names the empty sections', unchecked(withoutHeaders), ['[product names]', '[text patterns]', '[path patterns]']);
  expect('no list is said to be paths only', passLine(null).includes('paths only'), true);
  for (const broken of ['[other names]\nx', '[text patterns]\n(']) {
    let refused = false;
    try {
      parseTerms(broken);
    } catch {
      refused = true;
    }
    expect(`refuses ${JSON.stringify(broken)}`, refused, true);
  }
  if (failures.length) {
    for (const failure of failures) console.error(`self-test failed: ${failure}`);
    process.exit(1);
  }
  console.log('check-repo-rules self-test: ok');
}

if (process.argv.includes('--self-test')) selfTest();
else main();

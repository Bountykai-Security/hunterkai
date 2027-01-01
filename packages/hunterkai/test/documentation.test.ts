/**
 * The published documentation agrees with the command line: the command reference names every
 * command and option, the tier lists the documents recommend leave out no stronger tier, every
 * link between them leads somewhere, the framework page names the request data the spec packs
 * model, no text hides the question to npm, and the npm page is the README with absolute links
 * and image addresses.
 */

import assert from 'node:assert/strict';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';

import { LOAD_BEARING_ATOMS } from '../src/byok/prompt.js';
import { DEFAULT_DIFF_FAIL_ON } from '../src/commands/scan.js';
import { SUPPORTED_PLATFORMS } from '../src/engine/locate.js';
import { MCP_PROMPT_NAMES, MCP_TOOL_NAMES } from '../src/mcp/tool-names.js';
import { packageInfo } from '../src/package-info.js';
import { runCli, testHome } from './support/helpers.js';

const packageRoot = packageInfo().root;
const repositoryRoot = path.join(packageRoot, '..', '..');
const README = readFileSync(path.join(repositoryRoot, 'README.md'), 'utf8');
const NPM_PAGE = readFileSync(path.join(packageRoot, 'README.md'), 'utf8');
const REFERENCE = readFileSync(path.join(repositoryRoot, 'docs', 'reference.md'), 'utf8');
const CI_GUIDE = readFileSync(path.join(repositoryRoot, 'docs', 'continuous-integration.md'), 'utf8');
const CHANGELOG = readFileSync(path.join(repositoryRoot, 'CHANGELOG.md'), 'utf8');
const AGENT_GUIDE = readFileSync(path.join(repositoryRoot, 'docs', 'coding-agents.md'), 'utf8');
const FRAMEWORKS = readFileSync(path.join(repositoryRoot, 'docs', 'supported-frameworks.md'), 'utf8');
const RELEASE_GUIDE = readFileSync(path.join(repositoryRoot, 'docs', 'releasing.md'), 'utf8');
const PLATFORMS = readFileSync(path.join(repositoryRoot, 'docs', 'platforms-and-windows.md'), 'utf8');

/** The text of a Markdown document with each run of white space as one space. */
function unwrapped(text: string): string {
  return text.replace(/\s+/g, ' ');
}

/** Every published document of the repository, by its path. */
function documents(): string[] {
  return [
    ...readdirSync(repositoryRoot).filter((name) => name.endsWith('.md')),
    ...readdirSync(path.join(repositoryRoot, 'docs')).filter((name) => name.endsWith('.md')).map((name) => `docs/${name}`),
  ];
}

/** One spec pack, as text. */
function specPack(name: string): string {
  return readFileSync(path.join(repositoryRoot, 'specs', `${name}.yaml`), 'utf8');
}

/** Every spec pack of one language family, as one text. */
function specPacks(family: string): string {
  const packs = readdirSync(path.join(repositoryRoot, 'specs', family)).filter((file) => file.endsWith('.yaml'));
  return packs.map((file) => specPack(`${family}/${path.basename(file, '.yaml')}`)).join('\n');
}

/** The row of a table of the framework page that starts with `name`. */
function frameworkRow(name: string): string {
  return FRAMEWORKS.split('\n').find((line) => line.startsWith(`| **${name}**`)) ?? '';
}

/** The anchors GitHub gives the headings of a Markdown text. */
function headingAnchors(text: string): Set<string> {
  const headings = [...text.replace(/^```[^]*?^```/gm, '').matchAll(/^#+ (.+)$/gm)].map((match) => match[1] ?? '');
  return new Set(headings.map((heading) => heading.toLowerCase().replace(/[^\p{L}\p{N} _-]/gu, '').replaceAll(' ', '-')));
}

/** The indented lines of one section (`Options:`, `Commands:`) of a help text. */
function helpSection(help: string, title: string): string[] {
  const lines = help.split('\n');
  const start = lines.indexOf(title);
  if (start < 0) return [];
  const end = lines.indexOf('', start);
  return lines.slice(start + 1, end < 0 ? undefined : end);
}

/** The first capture of `pattern` in each line it matches. */
function captures(lines: string[], pattern: RegExp): string[] {
  return lines.flatMap((line) => pattern.exec(line)?.[1] ?? []);
}

/** Every command that runs something, with its options, read from the help the CLI prints. */
async function commandsAndOptions(parents: string[] = []): Promise<Array<{ command: string[]; options: string[] }>> {
  const { stdout } = await runCli([...parents, '--help'], { env: testHome().env });
  const names = captures(helpSection(stdout, 'Commands:'), /^ {2}([a-z][a-z-]*)/).filter((name) => name !== 'help');
  if (names.length === 0) {
    const options = captures(helpSection(stdout, 'Options:'), /^ {2}(?:-\w, )?(--[a-z-]+)/).filter((name) => name !== '--help');
    return [{ command: parents, options }];
  }
  const found: Array<{ command: string[]; options: string[] }> = [];
  for (const name of names) found.push(...(await commandsAndOptions([...parents, name])));
  return found;
}

/** The rows of the reference's command table that describe `command`. */
function referenceRows(command: string[]): string[] {
  return REFERENCE.split('\n').filter((line) => {
    const words: string[] = /^\| `hunterkai ([^`]*)`/.exec(line)?.[1]?.match(/[a-z][a-z-]*/g) ?? [];
    return words[0] === command[0] && command.slice(1).every((word) => words.includes(word));
  });
}

describe('documentation', () => {
  it('names every command and option in the command reference', async () => {
    const commands = await commandsAndOptions();
    assert.ok(commands.some(({ command, options }) => command.join(' ') === 'scan' && options.includes('--fail-on')));
    const missing: string[] = [];
    for (const { command, options } of commands) {
      const name = command.join(' ');
      const rows = referenceRows(command);
      if (rows.length === 0) missing.push(name);
      for (const option of options) {
        // The options of `scan` and `audit` have a table of their own.
        const inTable = (name === 'scan' || name === 'audit') && new RegExp(`^\\| \`${option}[ \`]`, 'm').test(REFERENCE);
        const inRow = rows.some((row) => new RegExp(`${option}(?![a-z-])`).test(row));
        if (!inTable && !inRow) missing.push(`${name} ${option}`);
      }
    }
    assert.deepEqual(missing, []);
  });

  it('names every tool and prompt an agent gets in the command reference', () => {
    const agentMode = REFERENCE.slice(REFERENCE.indexOf('## Agent mode (MCP)'), REFERENCE.indexOf('## Hand-over to a coding agent'));
    const rows = agentMode.split('\n').filter((line) => line.startsWith('| `')).map((line) => line.split('|')[1] ?? '');
    const named = rows.flatMap((cell) => [...cell.matchAll(/`(\w+)`/g)].map((match) => match[1] ?? ''));
    assert.deepEqual(named.sort(), [...MCP_TOOL_NAMES].sort());
    for (const prompt of MCP_PROMPT_NAMES) assert.ok(agentMode.includes(`a prompt, \`${prompt}\``), prompt);
  });

  it('recommends no --fail-on list that lets a finding stronger than a candidate pass', () => {
    for (const [file, text] of Object.entries({ 'README.md': README, 'docs/reference.md': REFERENCE, 'docs/continuous-integration.md': CI_GUIDE })) {
      const lists = [...text.matchAll(/--fail-on\s+([a-z][a-z,-]*)/g)].map((match) => (match[1] ?? '').split(','));
      assert.ok(lists.length > 0, `${file} shows no --fail-on list`);
      for (const list of lists.filter((tiers) => tiers.includes('candidate'))) {
        assert.deepEqual(DEFAULT_DIFF_FAIL_ON.filter((tier) => !list.includes(tier)), [], `${file}: --fail-on ${list.join(',')}`);
      }
    }
  });

  it('names the request data the spec packs model, and no more', () => {
    // The paths of the rows themselves. What a row names below them, such as pipes, takes data away.
    const decorators = [...specPack('js/nestjs').matchAll(/^ {4}paths: \["@nestjs\/common\.\{([^}]+)\}"\]/gm)].flatMap((match) => match[1]?.split(',') ?? []);
    assert.ok(decorators.length > 0);
    const namedDecorators = [...frameworkRow('NestJS').matchAll(/`@(\w+)\(\)`/g)].map((match) => match[1]);
    assert.deepEqual(namedDecorators.sort(), decorators.sort());

    const sources = /^sources:\n([^]*?)^\w/m.exec(specPack('js/nextjs'))?.[1] ?? '';
    const requestTypes = new Set([...sources.matchAll(/"(?:next(?:\/server)?\.)?(\w*Request)\./g)].map((match) => match[1]));
    assert.ok(requestTypes.size > 0);
    const namedTypes = new Set([...frameworkRow('Next.js').matchAll(/`(\w*Request)`/g)].map((match) => match[1]));
    assert.deepEqual([...namedTypes].sort(), [...requestTypes].sort());
    // The props Next.js hands to a page.
    const pageProps = new Set([...sources.matchAll(/\bnext\.PageProps\.(\w+)/g)].map((match) => match[1]));
    assert.ok(pageProps.size > 0);
    const namedProps = new Set([...frameworkRow('Next.js').matchAll(/`(\w*params)`/gi)].map((match) => match[1]));
    assert.deepEqual([...namedProps].sort(), [...pageProps].sort());

    const wsgiServer = /wsgiref-application\n +paths: \[([\w.]+)\]/.exec(specPack('python/http-server'))?.[1];
    assert.ok(wsgiServer !== undefined);
    assert.ok(frameworkRow('Python standard library').includes(`\`${wsgiServer}\``));

    // Some of that data gives only Plausible findings, which the default report does not list.
    assert.match(FRAMEWORKS, /Plausible[^]*`hunterkai scan \. --show all`/);
  });

  it('names no JavaScript database library without a model', () => {
    const packs = specPacks('js').toLowerCase();
    for (const topic of ['SQL', 'MongoDB']) {
      const libraries = (frameworkRow(topic).split('|')[3] ?? '').split(',').map((name) => name.trim());
      assert.ok(libraries.length > 1, topic);
      assert.deepEqual(libraries.filter((name) => !packs.includes(name.toLowerCase())), [], topic);
    }
  });

  it('says how an agent user gets every candidate', () => {
    // The text and Markdown reports stop at 20 candidates.
    const everyCandidate = /[^.]*\bevery candidate\b[^]*?(?=\n- |\n\n)/.exec(AGENT_GUIDE)?.[0] ?? '';
    assert.match(everyCandidate, /`hunterkai scan \. --format json --output [\w.]+`/);
  });

  it('names every claim an agent has to submit before a finding is raised', () => {
    assert.deepEqual(LOAD_BEARING_ATOMS.filter((claim) => !AGENT_GUIDE.includes(`\`${claim}\``)), []);
  });

  it('states the limit on checks in the same words in the README and the changelog', () => {
    const limit = 'HunterKai applies the sanitizers it knows. It does not yet evaluate most checks in your code, so a candidate may already be protected.';
    for (const [file, text] of Object.entries({ 'README.md': README, 'CHANGELOG.md': CHANGELOG })) {
      assert.ok(unwrapped(text).includes(limit), file);
    }
  });

  it('says that HunterKai asks npm for newer versions, and hides it nowhere', () => {
    const sources = readdirSync(path.join(packageRoot, 'src'), { recursive: true, encoding: 'utf8' }).filter((name) => /\.tsx?$/.test(name));
    for (const file of [...documents(), 'packages/hunterkai/README.md', ...sources.map((name) => path.join('packages', 'hunterkai', 'src', name))]) {
      const text = unwrapped(readFileSync(path.join(repositoryRoot, file), 'utf8'));
      // The engine itself opens no connection at all.
      const claims = text.replaceAll('the engine makes no network call of its own', '');
      assert.doesNotMatch(claims, /network calls? of its own|no update check|nothing leaves this machine/i, file);
    }
    for (const [file, text] of Object.entries({ 'README.md': README, 'docs/reference.md': REFERENCE })) {
      assert.match(unwrapped(text), /says nothing about you[^.]* or your code/, file);
      assert.ok(text.includes('hunterkai config set updates.check false'), file);
    }
    for (const name of ['https://registry.npmjs.org/hunterkai', 'HUNTERKAI_NO_UPDATE_CHECK', 'NO_UPDATE_NOTIFIER']) assert.ok(REFERENCE.includes(name), name);
  });

  it('promises no time for news about a version, because a short scan may end before npm answers', () => {
    for (const file of documents()) assert.doesNotMatch(unwrapped(readFileSync(path.join(repositoryRoot, file), 'utf8')), /\bwithin (?:about )?a day\b/i, file);
    for (const file of ['SECURITY.md', 'docs/reference.md', 'docs/releasing.md']) {
      assert.match(unwrapped(readFileSync(path.join(repositoryRoot, file), 'utf8')), /\bmay end before npm answers\b/, file);
    }
  });

  it('names the ways past a pull request job in the README and in the guide', () => {
    const ways = [
      '`.github/workflows`',
      '`package.json` starts',
      'a check that HunterKai cannot work out in front of the dangerous call',
      '`node_modules`',
      'another ending',
      'It does not write the dangerous call out',
      '--base-results',
    ];
    for (const [file, text] of Object.entries({ 'README.md': README, 'docs/continuous-integration.md': CI_GUIDE })) {
      assert.deepEqual(ways.filter((way) => !unwrapped(text).includes(way)), [], file);
    }
  });

  it('says that a folder for tests can hold code that runs in production', () => {
    for (const [file, text] of Object.entries({ 'README.md': README, 'docs/reference.md': REFERENCE, 'docs/continuous-integration.md': CI_GUIDE })) {
      assert.match(unwrapped(text), /a route that a framework serves from such a folder, for example `app\/api\/test\/route\.ts`/, file);
      assert.match(unwrapped(text), /a server that `package\.json` starts from `examples\/`/, file);
    }
  });

  it('says whose import takes a file out of test scope', () => {
    // An import by other test code changes nothing.
    const decides = 'The name of the folder or file decides, unless code outside such folders and files imports it.';
    assert.ok(unwrapped(README).includes(decides));
    assert.match(unwrapped(REFERENCE), /a test path that production code imports/);
  });

  it('states the limit on masks in the same words in the README and the reference', () => {
    const limit = 'That is enough to test guesses, so treat a weak password as disclosed when others can read a report that shows its mask.';
    for (const [file, text] of Object.entries({ 'README.md': README, 'docs/reference.md': REFERENCE })) {
      assert.ok(unwrapped(text).includes(limit), file);
    }
  });

  it('offers a place for questions where a blank issue is not possible', () => {
    const chooser = readFileSync(path.join(repositoryRoot, '.github', 'ISSUE_TEMPLATE', 'config.yml'), 'utf8');
    const questions = /^- Questions and ideas: \[[^\]]+\]\(([^)]+)\)/m.exec(README)?.[1] ?? '';
    assert.match(questions, /^https:/);
    assert.ok(captures(chooser.split('\n'), /^ +url: (\S+)$/).includes(questions), questions);
  });

  it('checks who built a package with the workflow and the tag that signed it', () => {
    const { version } = packageInfo();
    for (const [file, text] of Object.entries({ 'README.md': README, 'docs/platforms-and-windows.md': PLATFORMS })) {
      const [, platform = '', packed] = /^npm pack @hunterkai\/engine-(\S+)@(\S+)\n/m.exec(text) ?? [];
      assert.ok(SUPPORTED_PLATFORMS.has(platform), file);
      assert.equal(packed, version, file);
      const command = /^gh attestation verify (\S+) --repo (\S+) --signer-workflow (\S+) --source-ref (\S+)$/m.exec(text) ?? [];
      const [, packedFile, repository = '', workflow = '', ref] = command;
      assert.equal(packedFile, `hunterkai-engine-${platform}-${version}.tgz`, file);
      assert.ok(README.includes(`https://github.com/${repository}/releases`), file);
      assert.ok(workflow.startsWith(`${repository}/`) && existsSync(path.join(repositoryRoot, workflow.slice(repository.length + 1))), file);
      assert.equal(ref, `refs/tags/v${version}`, file);
    }
  });

  it('names every place where a release has to raise the version', () => {
    const { version } = packageInfo();
    const [, step = ''] = /^1\. \*\*Raise the version\*\*([^]*?)```sh/m.exec(RELEASE_GUIDE) ?? [];
    const sections = README.split(/^## /m).filter((section) => section.includes(version)).map((section) => section.split('\n', 1)[0]);
    assert.ok(sections.length > 0);
    assert.deepEqual(sections.filter((heading) => !step.includes(`"${heading}"`)), [], 'sections of README.md');
    for (const [file, text] of Object.entries({ 'docs/continuous-integration.md': CI_GUIDE, 'docs/platforms-and-windows.md': PLATFORMS })) {
      assert.ok(text.includes(version) && step.includes(`\`${file}\``), file);
    }
  });

  it('links only to files and headings that exist', () => {
    const broken: string[] = [];
    for (const document of documents()) {
      const text = readFileSync(path.join(repositoryRoot, document), 'utf8');
      for (const [, target = ''] of text.matchAll(/\]\((?![a-z]+:)([^)\s]+)\)/g)) {
        const [file = '', anchor] = target.split('#');
        const linked = file === '' ? path.join(repositoryRoot, document) : path.join(repositoryRoot, path.dirname(document), file);
        if (!existsSync(linked)) broken.push(`${document}: ${target}`);
        else if (anchor !== undefined && !headingAnchors(readFileSync(linked, 'utf8')).has(anchor)) broken.push(`${document}: ${target}`);
      }
    }
    assert.deepEqual(broken, []);
  });

  it('publishes the README as the npm page, with absolute links and image addresses', () => {
    // A page of GitHub shows an image; npm needs the address of the file itself.
    const images = README.replace(/!\[([^\]]*)\]\((docs\/images\/)/g, '![$1](https://raw.githubusercontent.com/Bountykai-Security/hunterkai/main/$2');
    const expected = images.replace(/\]\((docs\/|LICENSE|SECURITY\.md|CONTRIBUTING\.md|CHANGELOG\.md)/g, '](https://github.com/Bountykai-Security/hunterkai/blob/main/$1');
    assert.ok(NPM_PAGE === expected, 'packages/hunterkai/README.md is not README.md with absolute links and image addresses');
  });
});

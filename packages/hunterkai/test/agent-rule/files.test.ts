/**
 * Where the rule is written, on a real file system: never through a link or a junction, never into a
 * file HunterKai cannot be sure of, with the rights the file had, and only what the person was shown.
 */

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { chmodSync, chownSync, existsSync, linkSync, lstatSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';

import { carryOut, hiddenFromCodex, personalFiles, planChange, projectFiles, type RuleChange, type RuleFile } from '../../src/agent-rule/files.js';
import { RULE_BEGIN, RULE_END, agentRule } from '../../src/agent-rule/text.js';
import { tempDir } from '../support/helpers.js';

const SECTION = agentRule('project');
const { platform } = process;
const WINDOWS = platform === 'win32';
const MEGABYTE = 1024 * 1024;

/** A link to a folder; on Windows a junction, which everybody may make. */
function linkFolder(target: string, at: string): void {
  symlinkSync(target, at, WINDOWS ? 'junction' : 'dir');
}

/** A link to a file, or false where this person may not make one. */
function linkFile(target: string, at: string): boolean {
  try {
    symlinkSync(target, at, 'file');
    return true;
  } catch {
    return false;
  }
}

/** The two files of a project. */
function filesOf(root: string): { claude: RuleFile; agents: RuleFile } {
  const [claude, agents] = projectFiles(root);
  assert.ok(claude !== undefined && agents !== undefined);
  return { claude, agents };
}

/** Plan a change and carry it out at once. */
async function change(file: RuleFile, section: string | undefined, stateDir = tempDir()): Promise<RuleChange> {
  return carryOut(file, section, await planChange(file, section, platform), { platform, stateDir });
}

/** Everything below a folder: the names, what each is, and the text of the files. */
function tree(folder: string): Record<string, string> {
  const found: Record<string, string> = {};
  for (const name of readdirSync(folder, { recursive: true, encoding: 'utf8' }).sort()) {
    const info = lstatSync(path.join(folder, name));
    found[name] = info.isSymbolicLink() ? 'a link' : info.isDirectory() ? 'a folder' : readFileSync(path.join(folder, name), 'latin1');
  }
  return found;
}

/** Assert that a file is left alone for this reason, planned and carried out, and that nothing changes. */
async function leavesAlone(root: string, file: RuleFile, why: RegExp, section: string | undefined = SECTION): Promise<void> {
  const before = tree(root);
  const planned = await planChange(file, section, platform);
  assert.equal(planned.kind, 'refuse');
  assert.match('why' in planned ? planned.why : '', why);
  assert.deepEqual(tree(root), before);
  // A plan from before the file became what it is now does not help either.
  const done = await carryOut(file, section, { kind: 'create', text: `${SECTION}\n` }, { platform, stateDir: tempDir() });
  assert.equal(done.kind, 'refuse');
  assert.deepEqual(tree(root), before);
}

describe('the files for the rule of a project', () => {
  it('are made with their folders, and all of it goes away again', async () => {
    const [root, stateDir] = [tempDir(), tempDir()];
    const { claude, agents } = filesOf(root);
    for (const file of [claude, agents]) assert.equal((await change(file, SECTION, stateDir)).kind, 'create');
    const text = `${SECTION}\n`;
    assert.deepEqual(tree(root), { '.claude': 'a folder', [path.join('.claude', 'rules')]: 'a folder', [path.join('.claude', 'rules', 'hunterkai.md')]: text, 'AGENTS.md': text });
    if (!WINDOWS) assert.equal(statSync(path.join(root, 'AGENTS.md')).mode & 0o7777 & ~0o644, 0, 'nobody else may change a rule');
    for (const file of [claude, agents]) assert.equal((await change(file, SECTION, stateDir)).kind, 'none');
    for (const file of [claude, agents]) assert.equal((await change(file, undefined, stateDir)).kind, 'delete');
    assert.deepEqual(tree(root), {});
    for (const file of [claude, agents]) assert.equal((await change(file, undefined, stateDir)).kind, 'none');
  });

  it('leave the folders of the person, empty ones too, and those that somebody else uses', async () => {
    const stateDir = tempDir();
    const own = tempDir();
    mkdirSync(path.join(own, '.claude'));
    await change(filesOf(own).claude, SECTION, stateDir);
    await change(filesOf(own).claude, undefined, stateDir);
    assert.deepEqual(tree(own), { '.claude': 'a folder' });

    const shared = tempDir();
    await change(filesOf(shared).claude, SECTION, stateDir);
    writeFileSync(path.join(shared, '.claude', 'settings.json'), '{}');
    await change(filesOf(shared).claude, undefined, stateDir);
    assert.deepEqual(tree(shared), { '.claude': 'a folder', [path.join('.claude', 'settings.json')]: '{}' });

    // Without its record, for a copy from somebody else, HunterKai does not know who made them.
    const copied = tempDir();
    await change(filesOf(copied).claude, SECTION, stateDir);
    await change(filesOf(copied).claude, undefined, tempDir());
    assert.deepEqual(tree(copied), { '.claude': 'a folder', [path.join('.claude', 'rules')]: 'a folder' });
  });

  it('keep every byte and every right of a file of the person', async () => {
    const root = tempDir();
    const { agents } = filesOf(root);
    const file = path.join(root, 'AGENTS.md');
    const group = WINDOWS ? undefined : process.getgroups?.().find((id) => id !== process.getgid?.());
    for (const text of ['Use tabs.\r\nRun the tests.', '\uFEFFBenutze Tabs für alles.  \n', '', '\n\n']) {
      for (const mode of WINDOWS ? [0o666] : [0o600, 0o664, 0o755, 0o606]) {
        rmSync(file, { force: true });
        writeFileSync(file, text);
        chmodSync(file, mode);
        if (group !== undefined) chownSync(file, process.getuid?.() ?? 0, group);
        const before = statSync(file);
        for (const [section, kind] of [[`${RULE_BEGIN}\nAn earlier text.\n${RULE_END}`, 'add'], [SECTION, 'replace'], [SECTION, 'none'], [undefined, 'take-out']] as const) {
          assert.equal((await change(agents, section)).kind, kind);
          const { mode: rights, uid, gid } = statSync(file);
          assert.deepEqual({ rights, uid, gid }, { rights: before.mode, uid: before.uid, gid: before.gid });
          assert.ok(readFileSync(file, 'utf8').startsWith(text));
        }
        assert.equal(readFileSync(file, 'utf8'), text);
      }
    }
    assert.deepEqual(readdirSync(root), ['AGENTS.md'], 'nothing else is left behind');
  });

  it('stay as they are when they are no text HunterKai can be sure of', async () => {
    const root = tempDir();
    const { agents } = filesOf(root);
    const file = path.join(root, 'AGENTS.md');
    for (const [content, why] of [
      [Buffer.from([0x55, 0x73, 0xff, 0x0a]), /^is not UTF-8 text$/],
      [Buffer.from('Use tabs.\n', 'utf16le'), /^is not UTF-8 text$/],
      [Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from('Use tabs.\n', 'utf16le')]), /^is not UTF-8 text$/],
      [Buffer.from('Benutze Tabs für alles.\n', 'latin1'), /^is not UTF-8 text$/],
      [Buffer.alloc(MEGABYTE + 1, 'a'), /^is larger than 1 MB$/],
      [Buffer.from(`Use tabs.\n${RULE_BEGIN}\nText\n`), /^has only one of the two marks/],
      [Buffer.from(`${SECTION}\n\n${SECTION}\n`), /^has the marks .* more than once$/],
    ] as const) {
      writeFileSync(file, content);
      await leavesAlone(root, agents, why);
    }
    writeFileSync(file, Buffer.alloc(MEGABYTE, 'a'));
    assert.equal((await planChange(agents, SECTION, platform)).kind, 'add', 'a file of exactly 1 MB is not too large');
  });

  it('stay as they are when they are a link, and so does what the link leads to', async (t) => {
    const outside = tempDir();
    writeFileSync(path.join(outside, 'CLAUDE.md'), 'Use tabs.\n');
    const root = tempDir();
    writeFileSync(path.join(root, 'CLAUDE.md'), 'Use tabs.\n');
    for (const target of ['CLAUDE.md', path.join(outside, 'CLAUDE.md'), 'nothing-is-here.md', path.join(outside, 'nothing-is-here.md')]) {
      const at = path.join(root, 'AGENTS.md');
      if (!linkFile(target, at)) return t.skip('this person may not make links to files');
      await leavesAlone(root, filesOf(root).agents, /^is a link, and HunterKai writes nothing through a link$/);
      await leavesAlone(root, filesOf(root).agents, /^is a link/, undefined);
      rmSync(at);
    }
    assert.deepEqual(tree(outside), { 'CLAUDE.md': 'Use tabs.\n' });
  });

  it('are not written behind a folder that is a link or a junction', async () => {
    for (const folders of [['.claude'], ['.claude', 'rules']]) {
      const [root, outside] = [tempDir(), tempDir()];
      mkdirSync(path.join(root, ...folders.slice(0, -1)), { recursive: true });
      linkFolder(outside, path.join(root, ...folders));
      await leavesAlone(root, filesOf(root).claude, new RegExp(`^lies behind a link \\(${folders.at(-1)}\\)`));
      assert.deepEqual(tree(outside), {});
      // Where the file is there already, nothing is changed or deleted through the link.
      mkdirSync(path.join(outside, 'rules'));
      for (const at of [path.join(outside, 'rules', 'hunterkai.md'), path.join(outside, 'hunterkai.md')]) writeFileSync(at, `${SECTION}\n`);
      const before = tree(outside);
      await leavesAlone(root, filesOf(root).claude, /^lies behind a link/, undefined);
      assert.deepEqual(tree(outside), before);
    }
    const root = tempDir();
    linkFolder(path.join(root, 'nothing-is-here'), path.join(root, '.claude'));
    await leavesAlone(root, filesOf(root).claude, /^lies behind a link|^cannot be read/);
    assert.ok(!existsSync(path.join(root, 'nothing-is-here')));
  });

  it('stay as they are when the file has another name too', async () => {
    const root = tempDir();
    writeFileSync(path.join(root, 'CLAUDE.md'), 'Use tabs.\n');
    linkSync(path.join(root, 'CLAUDE.md'), path.join(root, 'AGENTS.md'));
    await leavesAlone(root, filesOf(root).agents, /^is a link: the same file has another name too/);
  });

  it('stay as they are when something else has their name', async () => {
    const root = tempDir();
    mkdirSync(path.join(root, 'AGENTS.md'));
    writeFileSync(path.join(root, '.claude'), 'no folder');
    await leavesAlone(root, filesOf(root).agents, /^is no regular file$/);
    await leavesAlone(root, filesOf(root).claude, /^needs a folder \.claude, and something else has that name$/);
  });

  it('do not wait for a named pipe', { skip: WINDOWS }, async () => {
    const root = tempDir();
    execFileSync('mkfifo', [path.join(root, 'AGENTS.md')]);
    const { agents } = filesOf(root);
    assert.deepEqual(await planChange(agents, SECTION, platform), { kind: 'refuse', why: 'is no regular file' });
  });

  it('stay as they are when the person may not change them', { skip: process.getuid?.() === 0 }, async () => {
    const root = tempDir();
    const file = path.join(root, 'AGENTS.md');
    writeFileSync(file, 'Use tabs.\n');
    chmodSync(file, 0o444);
    try {
      await leavesAlone(root, filesOf(root).agents, /^is a file that you may not change$/);
    } finally {
      chmodSync(file, 0o644);
    }
  });

  it('stay as they are when they belong to somebody else', { skip: WINDOWS || process.getuid?.() === 0 }, async () => {
    const root = tempDir();
    const file = path.join(root, 'AGENTS.md');
    writeFileSync(file, 'Use tabs.\n');
    const { getuid } = process;
    process.getuid = () => statSync(file).uid + 1;
    try {
      await leavesAlone(root, filesOf(root).agents, /^belongs to another user$/);
    } finally {
      process.getuid = getuid;
    }
  });

  it('say so when they cannot be written, and leave nothing half done', { skip: WINDOWS || process.getuid?.() === 0 }, async () => {
    const root = tempDir();
    writeFileSync(path.join(root, 'AGENTS.md'), 'Use tabs.\n');
    const { claude, agents } = filesOf(root);
    const before = tree(root);
    chmodSync(root, 0o555);
    try {
      for (const file of [claude, agents]) {
        const done = await change(file, SECTION);
        assert.equal(done.kind, 'refuse');
        assert.match('why' in done ? done.why : '', /^could not be changed \(.*(?:EACCES|permission denied)/);
      }
      assert.deepEqual(tree(root), before);
    } finally {
      chmodSync(root, 0o755);
    }
  });

  it('stay as they are when they are not what the person was shown', async () => {
    const root = tempDir();
    const { claude, agents } = filesOf(root);
    const file = path.join(root, 'AGENTS.md');
    const where = { platform, stateDir: tempDir() };
    const changed = { kind: 'refuse', why: 'was changed in the meantime. Run the command again' };

    // A file that was not there when the question was asked.
    const made = await planChange(agents, SECTION, platform);
    writeFileSync(file, 'Use tabs.\n');
    assert.deepEqual(await carryOut(agents, SECTION, made, where), changed);
    assert.equal(readFileSync(file, 'utf8'), 'Use tabs.\n');

    // A line that was written since.
    const added = await planChange(agents, SECTION, platform);
    writeFileSync(file, 'Use tabs.\nRun the tests.\n');
    assert.deepEqual(await carryOut(agents, SECTION, added, where), changed);
    assert.equal(readFileSync(file, 'utf8'), 'Use tabs.\nRun the tests.\n');

    // The same before a file is deleted. Its folders stay too.
    await change(claude, SECTION);
    const removed = await planChange(claude, undefined, platform);
    assert.equal(removed.kind, 'delete');
    const rule = path.join(root, '.claude', 'rules', 'hunterkai.md');
    writeFileSync(rule, `${SECTION}\nMy own words.\n`);
    assert.deepEqual(await carryOut(claude, undefined, removed, where), changed);
    assert.ok(existsSync(rule));

    // Lines between the marks that HunterKai did not write, where only its own were to go.
    const outside = readFileSync(file, 'utf8');
    writeFileSync(file, `${outside}\n${SECTION}\n`);
    const taken = await planChange(agents, undefined, platform);
    assert.equal(taken.kind, 'take-out');
    const own = `${outside}\n${SECTION.replace(RULE_END, `Run the linter too.\n${RULE_END}`)}\n`;
    writeFileSync(file, own);
    assert.deepEqual(await carryOut(agents, undefined, taken, where), changed);
    assert.equal(readFileSync(file, 'utf8'), own);

    // A file that is gone: no plan for its text brings it back.
    const replaced = await planChange(agents, SECTION, platform);
    rmSync(file);
    assert.equal((await carryOut(agents, SECTION, replaced, where)).kind, 'refuse');
    assert.ok(!existsSync(file));
  });

  it('get the rule once when several runs write it at the same time', async () => {
    for (const text of [undefined, 'Use tabs.\n']) {
      const [root, stateDir] = [tempDir(), tempDir()];
      const { claude, agents } = filesOf(root);
      if (text !== undefined) writeFileSync(path.join(root, 'AGENTS.md'), text);
      const runs = await Promise.all(Array.from({ length: 8 }, () => Promise.all([change(claude, SECTION, stateDir), change(agents, SECTION, stateDir)])));
      assert.deepEqual(runs.flat().filter(({ kind }) => kind === 'refuse'), []);
      for (const file of [path.join(root, '.claude', 'rules', 'hunterkai.md'), path.join(root, 'AGENTS.md')]) {
        assert.equal(readFileSync(file, 'utf8').split(RULE_BEGIN).length, 2, file);
      }
      assert.deepEqual(readdirSync(path.join(root, '.claude', 'rules')), ['hunterkai.md'], 'nothing else is left behind');
    }
  });

  it('go only where the agent that was named reads them', () => {
    const names = (host: 'claude-code' | 'codex' | 'cursor'): string[] => projectFiles('/project', host).map(({ name }) => name);
    assert.deepEqual(names('claude-code'), ['.claude/rules/hunterkai.md']);
    assert.deepEqual(names('codex'), ['AGENTS.md']);
    assert.deepEqual(names('cursor'), ['AGENTS.md']);
  });
});

describe('the files for all projects of a person', () => {
  it('lie in the folders of the agents that are there', async () => {
    const home = tempDir();
    assert.deepEqual(await personalFiles(home, {}, platform), {
      files: [],
      absent: [{ host: 'claude-code', folder: path.join(home, '.claude') }, { host: 'codex', folder: path.join(home, '.codex') }],
    });
    for (const name of ['.claude', '.codex']) mkdirSync(path.join(home, name));
    const { files, absent } = await personalFiles(home, {}, platform);
    assert.deepEqual(files.map(({ name }) => name), [path.join(home, '.claude', 'rules', 'hunterkai.md'), path.join(home, '.codex', 'AGENTS.md')]);
    assert.deepEqual(absent, []);
    assert.deepEqual((await personalFiles(home, {}, platform, 'cursor')).files, [], 'Cursor has no file for them');
  });

  it('lie where the person told an agent to keep them', async () => {
    const [home, own] = [tempDir(), tempDir()];
    mkdirSync(path.join(home, '.claude'));
    const env = { CLAUDE_CONFIG_DIR: own, CODEX_HOME: path.join(own, 'nothing-is-here') };
    const { files, absent } = await personalFiles(home, env, platform);
    assert.deepEqual(files.map(({ name }) => name), [path.join(own, 'rules', 'hunterkai.md')]);
    assert.deepEqual(absent, [{ host: 'codex', folder: path.join(own, 'nothing-is-here') }]);
    await assert.rejects(personalFiles(home, { CODEX_HOME: 'codex' }, platform), /CODEX_HOME must be an absolute path/);
  });

  it('are not written behind a link', async () => {
    const [home, elsewhere] = [tempDir(), tempDir()];
    linkFolder(elsewhere, path.join(home, '.claude'));
    const [file] = (await personalFiles(home, {}, platform, 'claude-code')).files;
    assert.ok(file !== undefined);
    await leavesAlone(home, file, /^lies behind a link \(\.claude\)/);
    assert.deepEqual(tree(elsewhere), {});
  });
});

describe('a rule that Codex may not read', () => {
  it('is said for a file that takes the place of AGENTS.md, and for one that is too long', async () => {
    const root = tempDir();
    const { claude, agents } = filesOf(root);
    const override = path.join(root, 'AGENTS.override.md');
    const plan = (): Promise<RuleChange> => planChange(agents, SECTION, platform);
    assert.deepEqual(await hiddenFromCodex(agents, await plan()), []);
    writeFileSync(override, '');
    assert.deepEqual(await hiddenFromCodex(agents, await plan()), [], 'an empty one does not count');
    writeFileSync(override, 'Use spaces.\n');
    assert.match((await hiddenFromCodex(agents, await plan())).join(), /AGENTS\.override\.md .* in place of AGENTS\.md/);
    assert.deepEqual(await hiddenFromCodex(claude, await plan()), []);
    rmSync(override);
    const room = 32 * 1024 - Buffer.byteLength(SECTION) - 2;
    writeFileSync(path.join(root, 'AGENTS.md'), `${'a'.repeat(room - 1)}\n`);
    assert.deepEqual(await hiddenFromCodex(agents, await plan()), []);
    writeFileSync(path.join(root, 'AGENTS.md'), `${'a'.repeat(room)}\n`);
    assert.match((await hiddenFromCodex(agents, await plan())).join(), /larger than 32 KiB/);
  });
});

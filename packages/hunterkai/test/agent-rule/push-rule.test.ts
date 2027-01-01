/**
 * The question of the setup about the rule, on real files: what it says about the place, and what a yes
 * writes there.
 */

import assert from 'node:assert/strict';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { describe, it } from 'node:test';

import { RULE_BEGIN, RULE_END, agentRule } from '../../src/agent-rule/text.js';
import { commandContext, type CommandContext } from '../../src/commands/context.js';
import { pushRule } from '../../src/onboarding/push-rule.js';
import { tempDir, testHome } from '../support/helpers.js';

const RULE = agentRule('all-projects');

/** A person with these folders of agents. */
function person(...folders: string[]): { home: string; ctx: CommandContext } {
  const home = tempDir();
  for (const folder of folders) mkdirSync(path.join(home, folder));
  const [stdin, stdout, stderr] = [new PassThrough(), new PassThrough(), new PassThrough()];
  const io = { stdin, stdout, stderr, env: testHome().env, cwd: home, platform: process.platform, arch: process.arch, now: () => new Date() };
  return { home, ctx: commandContext(io, { home }) };
}

describe('the rule in the setup', () => {
  it('names the place first, and is written after a yes', async () => {
    const { home, ctx } = person('.claude');
    const file = path.join(home, '.claude', 'rules', 'hunterkai.md');
    assert.deepEqual(await pushRule(ctx, 'claude-code', false), { next: 'ask', lines: [`${file}: a new file`] });
    assert.ok(!existsSync(file));
    const { next, lines } = await pushRule(ctx, 'claude-code', true);
    assert.equal(next, 'say');
    assert.equal(lines[0], `Wrote ${file}.`);
    assert.match(lines[1] ?? '', /Start your agent again.* run: hunterkai init --all-projects --host claude-code --remove$/);
    assert.equal(readFileSync(file, 'utf8'), `${RULE}\n`);
    assert.deepEqual((await pushRule(ctx, 'claude-code', false)).lines[0], `The rule is in ${file} already.`);
  });

  it('leaves alone what it cannot be sure of, and says how to go on', async () => {
    const { home, ctx } = person('.codex');
    const file = path.join(home, '.codex', 'AGENTS.md');
    const text = `Use tabs.\n${RULE_BEGIN}\n`;
    writeFileSync(file, text);
    for (const write of [false, true]) {
      const { next, lines } = await pushRule(ctx, 'codex', write);
      assert.equal(next, 'say');
      assert.match(lines.join('\n'), /AGENTS\.md stays as it is: it has only one of the two marks[^\n]*\n.*read it with: hunterkai init --all-projects --host codex --dry-run$/);
      assert.equal(readFileSync(file, 'utf8'), text);
    }
    // Lines that somebody wrote between the marks go only after a yes to a question that says so.
    writeFileSync(file, `${RULE_BEGIN}\nRun the linter.\n${RULE_END}\n`);
    const { next, lines } = await pushRule(ctx, 'codex', false);
    assert.equal(next, 'ask');
    assert.match(lines.join('\n'), /AGENTS\.md: this text takes the place of all lines between HunterKai's marks, and the rest stays as it is\. HunterKai does not know all lines between the marks, so read them first$/);
    const none = await pushRule(person().ctx, 'codex', true);
    assert.equal(none.next, 'say');
    assert.match(none.lines.join(), /^There is no folder .*\.codex, so there is no place for the rule yet\. Later, run: hunterkai init --all-projects --host codex$/);
  });

  it('is text to paste for Cursor, which has no file for it', async () => {
    const { ctx } = person('.cursor');
    assert.deepEqual(await pushRule(ctx, 'cursor', true), { next: 'paste', lines: RULE.split('\n') });
  });
});

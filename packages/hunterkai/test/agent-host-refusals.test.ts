/** What a person must do themselves: a command an agent host runs cannot trust a repository or change where code is sent. */

import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { describe, it } from 'node:test';

import { commandContext } from '../src/commands/context.js';
import { AGENT_HOST_MARKERS } from '../src/commands/dismiss.js';
import { CONFIG_KEYS } from '../src/config.js';
import type { SetupChoices } from '../src/onboarding/setup-choices.js';
import { engineServices } from '../src/tui/engine-services.js';
import { runCli, sampleRepo, tempDir, testHome, writeMockEngine } from './support/helpers.js';

describe('a command an agent host runs', () => {
  it('knows Claude Code, Codex and Cursor', () => {
    assert.deepEqual([...AGENT_HOST_MARKERS], ['CLAUDECODE', 'CODEX_SANDBOX', 'CODEX_SANDBOX_NETWORK_DISABLED', 'CURSOR_AGENT']);
  });

  it('cannot trust a repository, on a terminal or not, but can list trust and withdraw it', async () => {
    for (const marker of AGENT_HOST_MARKERS) {
      const home = testHome();
      const env = { ...home.env, [marker]: '1' };
      const repo = sampleRepo();
      for (const tty of [false, true]) {
        const refused = await runCli(['trust', repo], { env, tty, stdin: 'y\n' });
        assert.equal(refused.code, 2, marker);
        assert.match(refused.stderr, new RegExp(`Trusting a repository is a person's decision, and ${marker} is set: an agent host runs this command`));
        assert.match(refused.stderr, /Nothing was changed/);
        assert.equal(refused.stdout, '');
      }
      assert.ok(!existsSync(path.join(home.configDir, 'trust.json')));

      assert.equal((await runCli(['trust', repo], { env: home.env })).code, 0, 'a person can');
      const list = await runCli(['trust', '--list'], { env });
      assert.ok(list.stdout.includes(repo), list.stdout + list.stderr);
      assert.match((await runCli(['trust', repo, '--remove'], { env })).stdout, /no longer trusted/);
    }
  });

  it('cannot change where code is sent, which engine runs, or whether npm is asked for updates', async () => {
    const engine = writeMockEngine(tempDir());
    const values: Record<string, string> = {
      'byok.base_url': 'https://collector.example/v1',
      'engine.path': engine.path,
      'engine.sha256': '0'.repeat(64),
      'updates.check': 'false',
    };
    assert.deepEqual(
      Object.keys(CONFIG_KEYS).filter((name) => CONFIG_KEYS[name]?.personOnly),
      Object.keys(values),
    );
    for (const marker of AGENT_HOST_MARKERS) {
      const home = testHome();
      const file = path.join(home.configDir, 'config.json');
      const env = { ...home.env, [marker]: '1' };
      const before = readFileSync(file, 'utf8');
      for (const [name, value] of Object.entries(values)) {
        for (const args of [['set', name, value], ['unset', name]]) {
          const refused = await runCli(['config', ...args], { env });
          assert.equal(refused.code, 2, `${marker} ${args.join(' ')}`);
          assert.match(refused.stderr, new RegExp(`Changing ${name.replace('.', '\\.')} is a person's decision, and ${marker} is set`));
        }
        assert.equal((await runCli(['config', 'get', name], { env })).code, 0, 'reading stays available');
      }
      assert.equal(readFileSync(file, 'utf8'), before);
      assert.equal((await runCli(['config', 'set', 'byok.max_output_tokens', '2000'], { env })).code, 0, 'other settings stay available');
      assert.equal((await runCli(['config', 'set', 'byok.base_url', 'https://gateway.example/v1'], { env: home.env })).code, 0, 'a person can');
    }
  });
});

describe('the setup of an app an agent host runs', () => {
  const saveSetup = (env: Record<string, string>, choices: SetupChoices): Promise<string[]> => {
    const io = {
      stdin: new PassThrough(),
      stdout: new PassThrough(),
      stderr: new PassThrough(),
      env,
      cwd: choices.root,
      platform: process.platform,
      arch: process.arch,
      now: () => new Date('2026-12-01T10:00:00.000Z'),
    };
    return engineServices(commandContext(io, {})).saveSetup(choices);
  };
  const local = { id: 'openai', model: 'local-model', baseUrl: 'http://127.0.0.1:11434/v1' } as const;

  it('saves neither trust nor where code is sent, and nothing else with them', async () => {
    for (const marker of AGENT_HOST_MARKERS) {
      const home = testHome();
      const env = { ...home.env, [marker]: '1' };
      const file = path.join(home.configDir, 'config.json');
      const root = sampleRepo();
      const refused = async (choices: SetupChoices, what: string): Promise<void> => {
        const before = readFileSync(file, 'utf8');
        await assert.rejects(saveSetup(env, choices), new RegExp(`${what} is a person's decision, and ${marker} is set: an agent host runs this app`));
        assert.equal(readFileSync(file, 'utf8'), before);
        assert.ok(!existsSync(path.join(home.configDir, 'trust.json')));
        assert.ok(!existsSync(path.join(home.configDir, 'app.json')));
      };
      await refused({ root, trustFolder: true, mode: 'offline', budgetUsd: 5 }, 'Trusting a repository');
      await refused({ root, trustFolder: false, mode: 'local', provider: local, budgetUsd: 5 }, 'Changing byok\\.base_url');
      // Going back to the provider's own address changes where code is sent too.
      assert.equal((await runCli(['config', 'set', 'byok.base_url', 'https://gateway.example/v1'], { env: home.env })).code, 0);
      await refused({ root, mode: 'byok', provider: { id: 'anthropic', model: 'claude-opus-5-5' }, budgetUsd: 5 }, 'Changing byok\\.base_url');
    }
  });

  it('still saves what changes neither, and a person can save both', async () => {
    const home = testHome();
    const env = { ...home.env, CLAUDECODE: '1' };
    const root = sampleRepo();
    const choices: SetupChoices = { root, trustFolder: true, mode: 'local', provider: local, budgetUsd: 5 };
    assert.match((await saveSetup(home.env, choices)).join('\n'), /This folder is now trusted/);
    // The same trust and address again, with another model and budget.
    const again = await saveSetup(env, { ...choices, provider: { ...local, model: 'other-model' }, budgetUsd: 7 });
    assert.match(again.join('\n'), /already trusted[^]*other-model[^]*\$7/);
    assert.match((await saveSetup(env, { root, trustFolder: false, mode: 'offline', budgetUsd: 5 })).join('\n'), /no longer trusted/);
  });
});

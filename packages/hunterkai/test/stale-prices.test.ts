/**
 * How the age of a price table decides what the user is told: nothing while the prices are current,
 * a warning from 30 days on, and from 90 days on a refusal that says why nothing is sent, how to
 * update the table, and how to accept it for one run with an explicit flag. HunterKai never changes
 * the date itself.
 */

import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { describe, it } from 'node:test';

import { ANTHROPIC_DEFAULT_MODEL } from '../src/byok/anthropic.js';
import { KEY_ENV_VARS } from '../src/byok/keys.js';
import { PRICE_REFUSAL_AGE_DAYS, PRICE_WARNING_AGE_DAYS, builtinPriceTablePath } from '../src/byok/prices.js';
import { prepareByok } from '../src/byok/setup.js';
import type { ChatEvent } from '../src/chat/events.js';
import { resolveChatModel } from '../src/chat/model/setup.js';
import { createChatSession } from '../src/chat/session.js';
import { commandContext } from '../src/commands/context.js';
import type { CliIo } from '../src/io.js';
import { packageInfo } from '../src/package-info.js';
import { engineServices } from '../src/tui/engine-services.js';
import { EVERY_FEATURE } from './support/app-fakes.js';
import {
  SHIPPED_PRICE_DATE,
  daysAfterShippedPrices,
  readRecord,
  runCli,
  sampleRepo,
  tempDir,
  testHome,
  writeMockEngine,
} from './support/helpers.js';
import { scriptedAnthropic } from './support/scripted-provider.js';

const root = packageInfo().root;
const env = { [KEY_ENV_VARS.anthropic]: 'sk-ant-api03-stale-prices-test-key-0000' };
const LAST_QUIET_DAY = daysAfterShippedPrices(PRICE_WARNING_AGE_DAYS - 1);
const FIRST_WARNED_DAY = daysAfterShippedPrices(PRICE_WARNING_AGE_DAYS);
const LAST_GOOD_DAY = daysAfterShippedPrices(PRICE_REFUSAL_AGE_DAYS - 1);
const FIRST_REFUSED_DAY = daysAfterShippedPrices(PRICE_REFUSAL_AGE_DAYS);

const base = { env, platform: process.platform, packageRoot: root, allowStalePrices: false };

describe('a price table that is getting old', () => {
  it('is used without a word before day 30, with a warning from day 30, and refused from day 90', async () => {
    assert.deepEqual([PRICE_WARNING_AGE_DAYS, PRICE_REFUSAL_AGE_DAYS], [30, 90]);
    const at = (now: Date) => prepareByok({ ...base, config: { version: 1 }, now });
    assert.equal((await at(daysAfterShippedPrices(0))).priceWarning, undefined);
    assert.equal((await at(LAST_QUIET_DAY)).priceWarning, undefined);
    const warned = await at(FIRST_WARNED_DAY);
    assert.equal(
      warned.priceWarning,
      `the built-in price table is dated ${SHIPPED_PRICE_DATE}, 30 days ago: costs and the budget are computed from prices ` +
        'that may be out of date. Update HunterKai (npm i -g hunterkai@latest), or use your own table with current prices ' +
        '(hunterkai config set prices.file <absolute path of your table>). From 90 days on it is refused.',
    );
    assert.equal(warned.price.date, SHIPPED_PRICE_DATE);
    assert.match((await at(LAST_GOOD_DAY)).priceWarning ?? '', /89 days ago/);
    await assert.rejects(at(FIRST_REFUSED_DAY), /90 days ago/);
  });

  it('is warned about without announcing a refusal when the configuration accepts old prices', async () => {
    const config = { version: 1 as const, prices: { allow_stale: true } };
    for (const now of [FIRST_WARNED_DAY, LAST_GOOD_DAY, FIRST_REFUSED_DAY]) {
      for (const setup of [await prepareByok({ ...base, config, now }), await resolveChatModel({ ...base, config, now })]) {
        assert.match(setup.priceWarning ?? '', /days ago: .*may be out of date\./);
        assert.doesNotMatch(setup.priceWarning ?? '', /refused/);
      }
    }
  });

  it('lets a fresh configuration with the default model call the provider, and says in the scan when prices are old', async () => {
    const scan = async (now: Date, argv: string[] = []) => {
      const dir = tempDir();
      const record = path.join(dir, 'record.jsonl');
      const home = testHome(writeMockEngine(dir, { recordFile: record }));
      const { fetch, calls } = scriptedAnthropic();
      const result = await runCli(['scan', sampleRepo(), '--byok', '--budget', '1', ...argv], { env: { ...home.env, ...env }, deps: { fetch }, now });
      return { ...result, calls, record };
    };
    const current = await scan(daysAfterShippedPrices(0));
    assert.equal(current.code, 0, current.stderr);
    assert.ok(current.calls.length > 0, 'the provider was called');
    assert.ok(current.calls.every((c) => (JSON.parse(c.body) as { model: string }).model === ANTHROPIC_DEFAULT_MODEL));
    assert.doesNotMatch(current.stderr, /out of date/);

    const warned = await scan(FIRST_WARNED_DAY);
    assert.equal(warned.code, 0, warned.stderr);
    assert.equal(warned.calls.length, current.calls.length, 'the warning stops nothing');
    assert.match(warned.stderr, /^BYOK: the built-in price table is dated \S+, 30 days ago: .*may be out of date\./m);

    const refused = await scan(FIRST_REFUSED_DAY);
    assert.equal(refused.code, 2);
    assert.deepEqual(refused.calls, [], 'nothing is sent');
    assert.equal(readRecord(refused.record).length, 0, 'the engine was never started');

    const accepted = await scan(FIRST_REFUSED_DAY, ['--allow-stale-prices']);
    assert.equal(accepted.code, 0, accepted.stderr);
    assert.equal(accepted.calls.length, current.calls.length);
    assert.match(accepted.stderr, /90 days ago: .*may be out of date\./);
  });

  it('is announced once when a chat starts', async () => {
    const notices = async (now: Date): Promise<string[]> => {
      const home = testHome();
      const dirs = { config: home.configDir, state: home.stateDir };
      const events: ChatEvent[] = [];
      const session = await createChatSession({
        root: sampleRepo(),
        budgetUsd: 1,
        context: { io: { env: { ...home.env, ...env }, platform: process.platform, now: () => now }, pkg: { root }, dirs: () => dirs },
        engine: async () => {
          throw new Error('no question was asked');
        },
        onEvent: (event) => events.push(event),
      });
      await session.close();
      return events.flatMap((e) => (e.type === 'notice' ? [e.text] : []));
    };
    assert.deepEqual(await notices(LAST_QUIET_DAY), []);
    const [warning, ...rest] = await notices(FIRST_WARNED_DAY);
    assert.match(warning ?? '', /30 days ago: .*may be out of date\..* From 90 days on it is refused\.$/);
    assert.deepEqual(rest, []);
  });
});

describe('a price table that is too old', () => {
  it('explains how to update and how to accept it for one run, for the built-in table', async () => {
    await assert.rejects(prepareByok({ ...base, config: { version: 1 }, now: FIRST_REFUSED_DAY }), (error: Error) => {
      const text = error.message;
      assert.ok(
        text.startsWith(
          `the built-in price table is dated ${SHIPPED_PRICE_DATE}, 90 days ago, and prices 90 or more days old are refused, so no call is priced or sent.`,
        ),
        text,
      );
      assert.match(text, /\(1\) Update HunterKai \(npm i -g hunterkai@latest\): a newer release may ship a newer table\./);
      assert.ok(text.includes(`copy ${builtinPriceTablePath(root)}`), 'it names the file to copy');
      assert.match(text, /\(2\) Use a table with current prices: copy .*set its date to the day you took the prices, and run: hunterkai config set prices\.file <absolute path of your table>\./);
      assert.match(text, /\(3\) For this run only, accept the old prices: pass --allow-stale-prices to this command\./);
      assert.match(text, /Costs and the budget are then computed from prices that may be out of date\./);
      assert.ok(!text.includes('\n'), 'one line, so it reads the same in the terminal app');
      return error instanceof Error;
    });
  });

  it("explains how to update the user's own table, without suggesting an update of HunterKai", async () => {
    const file = path.join(tempDir(), 'my-prices.json');
    writeFileSync(
      file,
      JSON.stringify({ date: '2026-10-01', currency: 'USD', models: { [`anthropic/${ANTHROPIC_DEFAULT_MODEL}`]: { input: 4, output: 20 } } }),
    );
    const config = { version: 1 as const, prices: { file } };
    const update = `Update the prices in ${file} from your provider's price list, and set its date to the day you took them.`;
    const warned = await prepareByok({ ...base, config, now: new Date('2026-11-20T00:00:00Z') });
    assert.ok(warned.priceWarning?.startsWith(`${file} is dated 2026-10-01, 50 days ago: `), warned.priceWarning);
    assert.ok(warned.priceWarning?.includes(update), warned.priceWarning);
    assert.doesNotMatch(warned.priceWarning ?? '', /npm i -g/);
    await assert.rejects(prepareByok({ ...base, config, now: new Date('2027-01-05T00:00:00Z') }), (error: Error) => {
      const text = error.message;
      assert.ok(text.startsWith(`${file} is dated 2026-10-01, 96 days ago, `), text);
      assert.ok(text.includes(`(1) ${update}`), text);
      assert.match(text, /\(2\) For this run only, accept the old prices: pass --allow-stale-prices to this command\./);
      assert.doesNotMatch(text, /npm i -g/);
      return true;
    });
  });

  it('is accepted for one run with the flag, which changes no file', async () => {
    const before = readFileSync(builtinPriceTablePath(root), 'utf8');
    const setup = await prepareByok({ ...base, allowStalePrices: true, config: { version: 1 }, now: FIRST_REFUSED_DAY });
    assert.equal(setup.price.date, SHIPPED_PRICE_DATE, 'the prices keep their own date');
    assert.equal(readFileSync(builtinPriceTablePath(root), 'utf8'), before, 'nothing is rewritten');
  });

  it('is described in terms of the app for chat', async () => {
    const inputs = { config: { version: 1 as const }, env, platform: process.platform, packageRoot: root, now: FIRST_REFUSED_DAY };
    await assert.rejects(resolveChatModel(inputs), (error: Error) => {
      assert.match(error.message, /\(3\) For this run only, accept the old prices: start the app with `hunterkai --allow-stale-prices`, which keeps the old prices for that run only\./);
      assert.doesNotMatch(error.message, /to this command/);
      return true;
    });
    const accepted = await resolveChatModel({ ...inputs, allowStalePrices: true });
    assert.equal(accepted.price.date, SHIPPED_PRICE_DATE);
  });

  it('is explained by `scan --byok` with the flag that fixes it', async () => {
    const home = testHome(undefined, { byok: { provider: 'anthropic' } });
    const result = await runCli(['scan', sampleRepo(), '--byok'], { env: { ...home.env, ...env }, now: FIRST_REFUSED_DAY });
    assert.equal(result.code, 2);
    assert.match(result.stderr, /prices 90 or more days old are refused/);
    assert.match(result.stderr, /pass --allow-stale-prices to this command/);
    assert.match(result.stderr, /hunterkai config set prices\.file <absolute path of your table>/);
  });
});

describe('the app with an old price table', () => {
  function appServices(allowStalePrices: boolean) {
    const home = testHome();
    const io: CliIo = {
      stdin: new PassThrough(),
      stdout: new PassThrough(),
      stderr: new PassThrough(),
      env: { ...home.env, ...env },
      cwd: sampleRepo(),
      platform: process.platform,
      arch: process.arch,
      now: () => FIRST_REFUSED_DAY,
    };
    return { app: engineServices(commandContext(io, {}), { features: EVERY_FEATURE, allowStalePrices }), cwd: io.cwd };
  }

  it('refuses to open the chat, and says how to start the app with the flag', async () => {
    const { app, cwd } = appServices(false);
    try {
      await assert.rejects(app.openChat({ root: cwd, mode: 'byok', budgetUsd: 1 }, () => undefined), /start the app with `hunterkai --allow-stale-prices`/);
    } finally {
      await app.close();
    }
  });

  it('opens the chat when it was started with the flag', async () => {
    const { app, cwd } = appServices(true);
    try {
      const port = await app.openChat({ root: cwd, mode: 'byok', budgetUsd: 1 }, () => undefined);
      await port.close();
    } finally {
      await app.close();
    }
  });
});

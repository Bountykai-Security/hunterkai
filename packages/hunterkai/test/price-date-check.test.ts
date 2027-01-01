/**
 * The check a release runs on the price table it would ship (`scripts/check-price-date.mjs`): the
 * prices must have been taken in the last 7 days.
 */

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { symlinkSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { pathToFileURL } from 'node:url';

import { packageInfo } from '../src/package-info.js';
import { SHIPPED_PRICE_DATE, baseEnv, tempDir } from './support/helpers.js';

describe('the price date check of a release', () => {
  const script = path.join(packageInfo().root, 'scripts', 'check-price-date.mjs');
  const check = (...args: string[]) => spawnSync(process.execPath, [script, ...args], { encoding: 'utf8', env: baseEnv() });
  const table = (text: string): string => {
    const file = path.join(tempDir(), 'prices.json');
    writeFileSync(file, text);
    return file;
  };
  const daysAgo = (days: number): string => new Date(Date.now() - days * 24 * 60 * 60 * 1000).toISOString().slice(0, 10);

  it('accepts prices taken in the last 7 days and refuses older ones, future dates and anything that is no date', async () => {
    const { priceDateProblem } = (await import(pathToFileURL(script).href)) as {
      priceDateProblem: (date: unknown, now: Date) => string | undefined;
    };
    const now = new Date('2026-11-11T12:00:00Z');
    for (const date of ['2026-11-04', '2026-11-11', '2026-11-12']) assert.equal(priceDateProblem(date, now), undefined, date);
    assert.match(priceDateProblem('2026-11-03', now) ?? '', /dated 2026-11-03, 8 days ago/);
    assert.match(priceDateProblem('2026-11-13', now) ?? '', /in the future/);
    for (const date of ['2026-02-30', '11/11/2026', '', undefined, 20261111]) {
      assert.match(priceDateProblem(date, now) ?? '', /not a date written YYYY-MM-DD/, String(date));
    }
  });

  it('fails the workflow step with the reason, and reads the shipped table by default', () => {
    const current = check(table(JSON.stringify({ date: daysAgo(0) })));
    assert.equal(current.status, 0, current.stderr);
    for (const [text, reason] of [
      [JSON.stringify({ date: daysAgo(30) }), /cannot be released: it is dated .* days ago/],
      ['{}', /not a date written YYYY-MM-DD/],
      ['null', /not a date written YYYY-MM-DD/],
      ['{ not json', /cannot be released: /],
    ] as const) {
      const failed = check(table(text));
      assert.equal(failed.status, 1, text);
      assert.match(failed.stderr, reason);
    }
    assert.equal(check(path.join(tempDir(), 'missing.json')).status, 1);
    const shipped = check();
    assert.ok(`${shipped.stdout}${shipped.stderr}`.includes(SHIPPED_PRICE_DATE), 'the shipped table is the default');
  });

  it('checks the table when the repository is reached through a link', () => {
    const linked = path.join(tempDir(), 'linked-scripts');
    // A junction needs no privilege on Windows; other systems ignore the type and make a symbolic link.
    symlinkSync(path.dirname(script), linked, 'junction');
    const started = path.join(linked, path.basename(script));
    const outdated = table(JSON.stringify({ date: daysAgo(30) }));
    // Node.js names the module by its real path, or by the link when it is told to keep links.
    for (const flags of [[], ['--preserve-symlinks-main']]) {
      const failed = spawnSync(process.execPath, [...flags, started, outdated], { encoding: 'utf8', env: baseEnv() });
      assert.equal(failed.status, 1, `with [${flags.join()}]: ${failed.stdout}${failed.stderr}`);
      assert.match(failed.stderr, /cannot be released: it is dated .* days ago/);
    }
  });
});

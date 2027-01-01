import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import { afterEach, describe, it } from 'node:test';

import { badge, coloursAllowed, setColours, theme, type ColourDepth } from '../../src/tui/theme.js';
import { SEVERITIES } from '../../src/types.js';
import { BUILD_ROOT, baseEnv } from '../support/helpers.js';

/** The codes that set a foreground or background colour. */
const COLOUR = /\u001b\[(?:\d+;)*(?:3[0-8]|4[0-8]|9[0-7]|10[0-7])(?:;\d+)*m/g;

/** What the app writes to a terminal that supports colours, with these variables set. */
function output(env: Record<string, string>): string {
  const probe = path.join(BUILD_ROOT, 'test', 'support', 'colour-probe.js');
  const options = { env: { ...baseEnv(), FORCE_COLOR: '1', ...env }, encoding: 'utf8', timeout: 60_000, stdio: 'pipe' } as const;
  return JSON.parse(execFileSync(process.execPath, [probe], options)) as string;
}

describe('NO_COLOR', () => {
  it('leaves out every colour code, and only those', () => {
    const plain = output({ NO_COLOR: '1' });
    assert.match(plain, /4 findings in project, 3 to read first/);
    assert.match(plain, /What is wrong/);
    assert.match(plain, /Unknown command \/nothing/);
    assert.deepEqual(plain.match(COLOUR) ?? [], []);
    const coloured = output({});
    assert.ok((coloured.match(COLOUR) ?? []).length > 20, 'the same run has colours without it');
  });

  it('counts only when it is set to something', () => {
    assert.equal(coloursAllowed({}, 'linux'), true);
    assert.equal(coloursAllowed({ NO_COLOR: '' }, 'linux'), true);
    assert.equal(coloursAllowed({ NO_COLOR: '1' }, 'linux'), false);
    assert.equal(coloursAllowed({ NO_COLOR: '0' }, 'linux'), false);
    assert.equal(coloursAllowed({ no_color: '1' }, 'win32'), false, 'names have no case on Windows');
  });
});

describe('the colours of the app', () => {
  afterEach(() => setColours(true, 'every'));

  it('are asked of the terminal by the kind of colours it has, and the brand is never a red', () => {
    const codes = (level: string): string[] => output({ FORCE_COLOR: level }).match(COLOUR) ?? [];
    const every = codes('3');
    assert.ok(every.includes('\u001b[38;2;255;107;0m'), 'the orange itself');
    assert.ok(every.includes('\u001b[48;2;255;107;0m'), 'a key has it behind its letters');
    const palette = codes('2');
    assert.ok(palette.includes('\u001b[38;5;208m'), 'the orange of the palette');
    assert.ok(!palette.some((code) => code.includes('[38;2;') || code.includes('[48;2;')), palette.join(' '));
    const sixteen = output({ FORCE_COLOR: '1' });
    const named: string[] = sixteen.match(COLOUR) ?? [];
    assert.ok(named.includes('\u001b[93m') && named.includes('\u001b[103m'), 'the bright yellow, because the nearest colour would be a red');
    assert.ok(!named.some((code) => /[34]8;[25];/.test(code)), named.join(' '));
    assert.doesNotMatch(sixteen, /\u001b\[91m(?!█)/, 'only the bar of the critical findings is a bright red');
  });

  it('bring their letters where they bring the background, on every terminal', () => {
    for (const depth of ['every', '256', '16'] as const satisfies readonly ColourDepth[]) {
      setColours(true, depth);
      const looks = [theme.keyHint, ...SEVERITIES.map(badge)];
      for (const look of looks) {
        assert.ok(look.color !== undefined && look.backgroundColor !== undefined && look.color !== look.backgroundColor, depth);
        assert.notEqual(look.inverse, true);
      }
      assert.equal(new Set(SEVERITIES.map((severity) => badge(severity).backgroundColor)).size, SEVERITIES.length, 'no two severities look the same');
      assert.equal(theme.logo.length, 4);
    }
    setColours(false);
    for (const look of [theme.keyHint, ...SEVERITIES.map(badge)]) assert.deepEqual(look, { inverse: true, bold: true }, 'a badge is still one without colours');
    assert.deepEqual([theme.brand, theme.accent, theme.success, theme.muted, ...theme.logo], Array(8).fill(undefined));
  });
});

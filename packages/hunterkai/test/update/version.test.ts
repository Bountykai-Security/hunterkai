import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { isNewer, isVersion } from '../../src/update/version.js';

describe('version numbers', () => {
  it('are accepted only in their strict form', () => {
    for (const version of ['0.1.0', '10.20.30', '1.0.0-alpha', '1.0.0-alpha.1', '1.0.0-0.3.7', '1.0.0--', '99999999999999999999.0.0']) {
      assert.ok(isVersion(version), version);
    }
    const hostile = [
      '9.9.9; rm -rf ~',
      '9.9.9 && calc',
      '9.9.9`id`',
      '9.9.9$(id)',
      '9.9.9|sh',
      '9.9.9\n',
      '\n9.9.9',
      '9.9.9\r\nUpdate: something else',
      '9.9.9\u001b[31m',
      '9.9.9\u202e',
      '9.9.9\0',
      '9.9.9-x y',
      '9.9.9-\u0430',
      '٩.٩.٩',
      '--global',
      '../9.9.9',
      'https://example.com/hunterkai.tgz',
      'latest',
      '^9.9.9',
      '>=9.9.9',
      '9.9.9+build',
      'v9.9.9',
      '=9.9.9',
      ' 9.9.9',
      '9.9',
      '9',
      '9.9.9.9',
      '09.9.9',
      '9.9.9-01',
      '9.9.9-',
      '9.9.9-a..b',
      '',
      `9.9.9-${'a'.repeat(64)}`,
    ];
    for (const text of [...hostile, 9, 9.9, true, null, undefined, {}, ['9.9.9'], { toString: () => '9.9.9' }]) {
      assert.ok(!isVersion(text), JSON.stringify(text));
      assert.ok(!isNewer(text, '0.1.0'), JSON.stringify(text));
      assert.ok(!isNewer('0.1.0', text), JSON.stringify(text));
    }
  });

  it('are ordered as Semantic Versioning orders them', () => {
    const ascending = [
      '0.0.1',
      '0.1.0-0',
      '0.1.0-9',
      '0.1.0-10',
      '0.1.0-alpha',
      '0.1.0-alpha.1',
      '0.1.0-alpha.beta',
      '0.1.0-beta',
      '0.1.0-beta.2',
      '0.1.0-beta.11',
      '0.1.0-rc.1',
      '0.1.0',
      '0.1.1-rc.1',
      '0.1.1',
      '0.1.10',
      '0.2.0',
      '0.10.0',
      '1.0.0',
      '9007199254740993.0.0',
      '9007199254740994.0.0',
    ];
    for (const [i, a] of ascending.entries()) {
      for (const [j, b] of ascending.entries()) assert.equal(isNewer(a, b), i > j, `${a} against ${b}`);
    }
  });
});

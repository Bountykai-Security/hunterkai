/** Which files hold code, told by their names, as the engine does it. */

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';

import { isCodeName, isWorkflowName, mightBeRead } from '../../src/check/code-names.js';
import { packageInfo } from '../../src/package-info.js';

/** The endings for which `FileKind::from_path` of the engine gives a kind that `kind` matches. */
function engineEndings(kind: RegExp): string[] {
  const source = readFileSync(path.join(packageInfo().root, '..', '..', 'crates', 'hunterkai-core', 'src', 'lang.rs'), 'utf8');
  const start = source.indexOf('match ext {');
  assert.ok(start > 0, 'the engine tells a kind by the ending');
  const arms = source.slice(start, source.indexOf('_ => {', start));
  return [...arms.matchAll(/((?:"[a-z0-9]+"\s*\|?\s*)+)=>\s*\{?\s*FileKind::(\w+)/g)]
    .filter(([, , name = '']) => kind.test(name))
    .flatMap(([, endings = '']) => [...endings.matchAll(/"([a-z0-9]+)"/g)].map(([, ending = '']) => ending));
}

describe('names of files with code', () => {
  it('are those of the engine', () => {
    const code = engineEndings(/^(?:Source|Vue|Svelte)$/);
    assert.ok(code.includes('py') && code.includes('tsx') && code.includes('vue'), code.join());
    for (const ending of code) assert.ok(isCodeName(`app/name.${ending}`) && isCodeName(`NAME.${ending.toUpperCase()}`), ending);
    const others = engineEndings(/^(?!Source|Vue|Svelte)/);
    assert.ok(others.includes('json') && others.includes('pyi'), others.join());
    for (const ending of [...others, 'md', 'pyc']) assert.ok(!isCodeName(`app/name.${ending}`), ending);
    // The scan also reads settings, and nothing in the other kinds.
    const settings = engineEndings(/^Config$/);
    assert.ok(settings.includes('json') && settings.includes('env'), settings.join());
    for (const ending of others) assert.equal(mightBeRead(`app/name.${ending}`), settings.includes(ending), ending);
  });

  it('are no declarations, and need an ending', () => {
    for (const file of ['types.d.ts', 'types.d.mts', 'a/TYPES.D.CTS', 'py', '.py', 'app.py/notes', 'Makefile']) assert.ok(!isCodeName(file), file);
    assert.ok(isCodeName('app/[id].d.py') && isCodeName('.config/setup.js'));
  });

  it('of workflows lie in one folder', () => {
    for (const file of ['.github/workflows/test.yml', '.github/workflows/sub/test.YAML']) assert.ok(isWorkflowName(file), file);
    for (const file of ['service/.github/workflows/test.yml', '.github/dependabot.yml', '.github/workflows/test.json']) assert.ok(!isWorkflowName(file), file);
  });
});

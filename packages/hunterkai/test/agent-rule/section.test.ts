/**
 * The rule and its section in a text of a person: the text outside it never changes, and taking the
 * section out gives back what was there before.
 */

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { withSection, withoutSection, type WithSection } from '../../src/agent-rule/section.js';
import { RULE_BEGIN, RULE_END, agentRule } from '../../src/agent-rule/text.js';

const SECTION = agentRule('project');
const BYTE_ORDER_MARK = '\uFEFF';

/** The text with the section in it; fails when it is left alone. */
function put(text: string | undefined, section = SECTION): WithSection {
  const result = withSection(text, section);
  assert.ok('text' in result, JSON.stringify(result));
  return result;
}

/** The text without the section; fails when it is left alone. */
function takeOut(text: string): string | undefined {
  const result = withoutSection(text);
  assert.ok(result !== undefined && !('unclear' in result), JSON.stringify(result));
  return result.rest;
}

/** The section as it stands in a text with these line ends. */
function sectionWith(lineEnd: string): string {
  return SECTION.replaceAll('\n', lineEnd);
}

describe('the rule for coding agents', () => {
  it('is short, the same for every agent, and names no other command than the check', () => {
    for (const reach of ['project', 'all-projects'] as const) {
      const lines = agentRule(reach).split('\n');
      assert.equal(lines[0], RULE_BEGIN);
      assert.equal(lines.at(-1), RULE_END);
      const text = lines.slice(1, -1);
      assert.ok(text.length <= 25, `${text.length} lines`);
      // One token has four characters of English on average.
      assert.ok(text.join('\n').length / 4 <= 350, `${text.join('\n').length} characters`);
      // A window of 80 columns shows a line in one row, inside a frame too.
      assert.ok(Math.max(...text.map((line) => line.length)) <= 76);
      assert.deepEqual(new Set(text.join('\n').match(/`[^`]+`/g)), new Set(['`hunterkai check`', '`.hunterkai/`']));
    }
    const [project, everywhere] = [agentRule('project'), agentRule('all-projects')];
    assert.match(project, /This project uses HunterKai/);
    assert.match(everywhere, /installed on this computer/);
    assert.equal(project.slice(project.indexOf('1. Run')), everywhere.slice(everywhere.indexOf('1. Run')));
  });

  it('makes the agent check first and fix second, keeps what is hard to fix, and promises nothing', () => {
    const text = agentRule('project').replace(/\s+/g, ' ');
    for (const words of [
      'never runs the code and sends nothing',
      // An agent that asks for the exit code in the same command is no longer covered by a permission for this one.
      '`hunterkai check` as a single command',
      'The last line of its answer tells the result',
      'For each finding, also one that it could not decide, read the code it names and the code that calls it, and decide whether it is real',
      'not a proven bug: it can be a false alarm',
      'the smallest change that removes the cause',
      'If it is not real, change nothing, and tell the user',
      'Never hide a finding: no renaming, no ignore comment, no change in `.hunterkai/`',
      // A push sends what is committed, so a repair counts only from then on.
      'If you changed something, commit it and do step 1 again. Then push',
      'what is left and what could not be checked',
      'If you cannot fix a real finding safely, ask the user before you push',
      'Do not install anything yourself, and do not say that the code was checked',
      'No new findings does not mean that the code is secure',
    ]) assert.ok(text.includes(words), words);
  });
});

describe('the section in a text of a person', () => {
  it('is a file of its own where there was none, and nothing is left of it afterwards', () => {
    const made = put(undefined);
    assert.deepEqual(made, { text: `${SECTION}\n`, change: 'create', unknownLines: false });
    assert.equal(takeOut(made.text), undefined);
  });

  it('comes last, with the line ends of the text, and leaves the text as it was', () => {
    for (const [text, lineEnd] of [
      ['Use tabs.\n', '\n'],
      ['Use tabs.\r\nRun the tests.\r\n', '\r\n'],
      ['Use tabs.', '\n'],
      ['Use tabs.\r\nRun the tests.', '\r\n'],
      ['Use tabs.  \n\n\n', '\n'],
      [`${BYTE_ORDER_MARK}Use tabs.\r\n`, '\r\n'],
      [BYTE_ORDER_MARK, '\n'],
      ['', '\n'],
      ['\n', '\n'],
      ['Use tabs.\r', '\r\n'],
    ] as const) {
      const added = put(text);
      assert.equal(added.change, 'add');
      assert.ok(added.text.startsWith(text), JSON.stringify(text));
      assert.equal(added.text.slice(text.length).trim(), sectionWith(lineEnd));
      // A last line without an end stays the way this file ends.
      assert.equal(added.text.endsWith('\n'), text.endsWith('\n'));
      assert.equal(takeOut(added.text), text, JSON.stringify(text));
    }
  });

  it('is put in once: the second time nothing changes, whatever the line ends became', () => {
    for (const text of ['Use tabs.\n', 'Use tabs.', '', undefined]) {
      const once = put(text);
      assert.deepEqual(put(once.text), { text: once.text, change: 'none', unknownLines: false });
      // Git can write the file with other line ends into the next working tree.
      const converted = once.text.replaceAll('\n', '\r\n');
      assert.deepEqual(put(converted), { text: converted, change: 'none', unknownLines: false });
    }
  });

  it('takes the place of the text of another version, and leaves what is around it', () => {
    const [before, after] = ['Use tabs.\r\n\r\n', '\r\nRun the tests.\r\n'];
    const replaced = put(`${before}${RULE_BEGIN}\r\nAn earlier text.\r\n${RULE_END}${after}`);
    assert.deepEqual(replaced, { text: `${before}${sectionWith('\r\n')}${after}`, change: 'replace', unknownLines: true });
    assert.equal(put(`${SECTION}\n`, agentRule('all-projects')).change, 'replace');
  });

  it('tells the lines of a person between the marks from its own', () => {
    const everywhere = agentRule('all-projects');
    for (const lineEnd of ['\n', '\r\n']) {
      for (const text of [SECTION, everywhere].map((section) => `Use tabs.\n${section}\n`.replaceAll('\n', lineEnd))) {
        for (const other of [SECTION, everywhere]) assert.equal(put(text, other).unknownLines, false);
        assert.deepEqual(withoutSection(text), { rest: `Use tabs.${lineEnd}`, unknownLines: false });
        const own = text.replace(RULE_END, `Run the linter too.${lineEnd}${RULE_END}`);
        for (const other of [SECTION, everywhere]) assert.equal(put(own, other).unknownLines, true);
        assert.deepEqual(withoutSection(own), { rest: `Use tabs.${lineEnd}`, unknownLines: true });
      }
    }
    assert.deepEqual(withoutSection(`${RULE_BEGIN}\nRun the linter.\n${RULE_END}\n`), { unknownLines: true });
  });

  it('can be taken out where a person wrote around it, and no two lines become one', () => {
    const added = put('Use tabs.\n').text;
    assert.equal(takeOut(`${added}Run the tests.\n`), 'Use tabs.\nRun the tests.\n');
    assert.equal(takeOut(`${put('Use tabs.').text}\nRun the tests.`), 'Use tabs.\nRun the tests.');
    assert.equal(takeOut(`${put(undefined).text}Run the tests.\n`), 'Run the tests.\n');
    assert.equal(takeOut(`Use tabs.\n${SECTION}\n`), 'Use tabs.\n', 'pasted right below a line');
    assert.equal(takeOut(`${put(undefined).text}\n \n`), undefined, 'empty lines are nothing');
  });

  it('is not touched where the marks do not say where it is', () => {
    for (const [text, why] of [
      [`Use tabs.\n${RULE_BEGIN}\nText\n`, /only one of the two marks/],
      [`Use tabs.\nText\n${RULE_END}\n`, /only one of the two marks/],
      [`${SECTION}\n${SECTION}\n`, /more than once/],
      [`${SECTION}\n${RULE_END}\n`, /more than once/],
      [`${RULE_END}\nText\n${RULE_BEGIN}\n`, /wrong order/],
      [`HunterKai writes between \`${RULE_BEGIN}\` and \`${RULE_END}\`.\n`, /inside other text/],
      [`${RULE_BEGIN} ${RULE_END}\n`, /inside other text/],
      [`> ${RULE_BEGIN}\n> Text\n> ${RULE_END}\n`, /inside other text/],
    ] as const) {
      for (const result of [withSection(text, SECTION), withoutSection(text)]) {
        assert.ok(result !== undefined && 'unclear' in result, text);
        assert.match(result.unclear, why);
      }
    }
    assert.equal(withoutSection('Use tabs.\n'), undefined);
  });

  it('gives back every text to the byte, however it is made', () => {
    // A fixed sequence of pseudo-random numbers, so that a failure can be repeated.
    let state = 0x2f6e2b1;
    const random = (below: number): number => {
      state = (Math.imul(state, 1_103_515_245) + 12_345) & 0x7fffffff;
      return (state >>> 8) % below;
    };
    const parts = ['\n', '\r\n', '\r', '\n\n', ' ', '\t', 'word', '# Heading', '```', '<!-- note -->', '- item', 'ü', '\u2028', BYTE_ORDER_MARK, '\u0000'];
    for (let attempt = 0; attempt < 4_000; attempt += 1) {
      const text = Array.from({ length: random(9) }, () => parts[random(parts.length)]).join('');
      const added = put(text);
      assert.equal(added.change, 'add');
      assert.ok(added.text.startsWith(text), JSON.stringify(text));
      assert.equal(takeOut(added.text), text, JSON.stringify(text));
      const earlier = put(text, `${RULE_BEGIN}\nAn earlier text.\n${RULE_END}`);
      const replaced = put(earlier.text);
      assert.equal(replaced.change, 'replace');
      assert.equal(takeOut(replaced.text), text, JSON.stringify(text));
    }
  });
});

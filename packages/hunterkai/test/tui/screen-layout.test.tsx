/**
 * The first screens a person sees, at the usual 80 by 24 and at other sizes: no label, path or
 * message is cut, nothing runs into its neighbour, and a screen fits the terminal.
 */

import assert from 'node:assert/strict';
import { afterEach, describe, it } from 'node:test';

import type { ReactElement } from 'react';

import type { AppFeatures } from '../../src/features.js';
import { SetupScreen } from '../../src/onboarding/setup-screen.js';
import { App } from '../../src/tui/app.js';
import { AppController, type TranscriptEntry } from '../../src/tui/app-controller.js';
import { ConfirmPrompt } from '../../src/tui/confirm-prompt.js';
import { DismissScreen } from '../../src/tui/dismiss-screen.js';
import { listLayout, listRows } from '../../src/tui/finding-list.js';
import { mostSevere } from '../../src/tui/finding-view.js';
import { HandoverScreen } from '../../src/tui/handover-screens.js';
import { InputBox } from '../../src/tui/input-box.js';
import { InputHistory } from '../../src/tui/input-history.js';
import { CLAW_COLUMNS } from '../../src/tui/logo.js';
import { nextStep } from '../../src/tui/next-step.js';
import { listedCommands } from '../../src/tui/slash-commands.js';
import { EntryView } from '../../src/tui/transcript.js';
import type { Finding, Severity } from '../../src/types.js';
import { EVERY_FEATURE, FakeServices, KEYS, NO_MODEL_FEATURES, badged, openScreen, settle, waitUntil } from '../support/app-fakes.js';
import { renderForTest, type Rendered } from '../support/ink-harness.js';
import { defaultFindings } from '../support/mock-engine.js';

const opened: Rendered[] = [];

afterEach(() => {
  for (const ui of opened.splice(0)) ui.unmount();
});

const SIZES = [
  [80, 24],
  [40, 24],
  [120, 40],
] as const;
const PATH = 'services/customer-accounts/src/controllers/billing/invoice-export-controller.js';
const MESSAGE =
  'MD5 and SHA-1 are broken for collision resistance and far too fast for passwords: use a password hash for a stored ' +
  'password, and SHA-256 or better where a digest protects against change. The last word of this message is hippopotamus.';

/** Eight findings; the severe ones are not the first the engine lists. */
function manyFindings(): Finding[] {
  const base = defaultFindings()[0] as Finding;
  const severities: Severity[] = ['low', 'medium', 'info', 'critical', 'high', 'critical', 'medium', 'low'];
  return severities.map((severity, i) => ({
    ...base,
    id: `HK-000${i + 1}`,
    occurrence_id: `hk1-00000000000000000000010${i}`,
    severity,
    title: `Finding number ${i + 1}: request data reaches a place where it must not arrive`,
    message: MESSAGE,
    location: { ...base.location, path: PATH, span: { ...base.location.span, start_line: 100 + i } },
  }));
}

/** The text of a box without its border and without the mark of what is chosen, the rows of one line joined. */
function unboxed(frame: string): string {
  return frame
    .split('\n')
    .map((line) => line.replace(/^│ ?/, '').replace(/ ?│$/, '').replace(/^ *▌/, '').trim())
    .join(' ')
    .replace(/\s+/g, ' ');
}

function assertFits(frame: string, columns: number, rows?: number): void {
  const lines = frame.split('\n');
  for (const line of lines) assert.ok([...line].length <= columns, `${[...line].length} columns: ${line}`);
  if (rows !== undefined) assert.ok(lines.length < rows, `${lines.length} rows:\n${frame}`);
}

for (const [columns, rows] of SIZES) {
  describe(`screens at ${columns} by ${rows}`, () => {
    const setup = async (features: AppFeatures, firstRun = false) => {
      const services = new FakeServices();
      const ui = renderForTest(
        <SetupScreen services={services} settings={services.settings} features={features} firstRun={firstRun} asksForUpdates onComplete={() => undefined} onCancel={() => undefined} />,
        columns,
        rows,
      );
      opened.push(ui);
      const until = (text: string) =>
        waitUntil(
          () => unboxed(ui.frame()).includes(text),
          () => ui.frame(),
        );
      await until('Welcome to HunterKai');
      return { ui, until };
    };

    const app = async (findings = manyFindings()) => {
      const services = new FakeServices();
      services.findingList = findings;
      const controller = new AppController(services, { version: '0.1.0', features: NO_MODEL_FEATURES });
      const ui = renderForTest(<App controller={controller} services={services} />, columns, rows);
      opened.push(ui);
      await controller.start();
      await settle();
      const until = (text: string) =>
        waitUntil(
          () => unboxed(ui.frame()).includes(text),
          () => ui.frame(),
        );
      /** The part of the frame that is drawn again and again: the last box and what is below it. */
      const live = (): string => openScreen(ui.frame());
      return { ui, services, until, live };
    };

    it('a first start asks one thing, with every choice whole', async () => {
      for (const features of [NO_MODEL_FEATURES, EVERY_FEATURE]) {
        const { ui } = await setup(features, true);
        const text = unboxed(ui.frame());
        for (const part of ['Folder: /work/project', 'Scan this folder now?', '1. Scan now', '2. Not now', '3. Look at the settings first', 'Enter choose ↑↓ move Esc skip']) assert.ok(text.includes(part), `${part}:\n${ui.frame()}`);
        assertFits(ui.frame(), columns, columns >= 80 ? rows : undefined);
      }
    });

    it('setup keeps every label whole, beside its description or above it', async () => {
      for (const features of [NO_MODEL_FEATURES, EVERY_FEATURE]) {
        const { ui, until } = await setup(features);
        assertFits(ui.frame(), columns, columns >= 80 ? rows : undefined);
        await ui.type(KEYS.enter);
        await until('Do you trust the files in this folder?');
        assertFits(ui.frame(), columns, rows);
        await ui.type('1');
        await until('Use HunterKai inside my agent');
        const frame = ui.frame();
        assertFits(frame, columns, rows);
        const labels = features.fix ? ['1. Offline', '2. My own API key', '3. A local model', '4. Use HunterKai inside my agent'] : ['1. Offline', '2. Use HunterKai inside my agent'];
        for (const label of labels) assert.ok(frame.includes(label), `${label} is on one row:\n${frame}`);
        assert.ok(unboxed(frame).includes('the engine only: zero model calls, your code stays on this machine'), frame);
        await ui.type('1');
        await until('Scan this folder now?');
        assertFits(ui.frame(), columns, rows);
        assert.doesNotMatch(ui.frames.join('\n'), /…(?! *│?\n)/, 'nothing is cut');
      }
    });

    it('what the app said before stands on rows that begin with a word', () => {
      const words = 'a word and a longer one stand on rows that end where the window does, or a little before it. '.repeat(4).trim();
      const entries: TranscriptEntry[] = [
        { id: 1, kind: 'line', tone: 'info', text: words },
        { id: 2, kind: 'block', title: words, text: words },
        { id: 3, kind: 'scan', title: 'Scan of project', before: [words], findings: [], more: 0, remarks: [words], after: [words] },
        { id: 4, kind: 'note', heading: words, title: words, text: words },
        { id: 5, kind: 'assistant', text: words },
        { id: 6, kind: 'user', text: words },
      ];
      for (let width = columns - 6; width <= columns; width += 1) {
        for (const entry of entries) {
          const ui = renderForTest(<EntryView entry={entry} columns={width} />, width, rows);
          opened.push(ui);
          const lines = ui.frame().split('\n').filter((line) => line.trim() !== '');
          assertFits(ui.frame(), width);
          const indents = new Set(lines.map((line) => line.length - line.trimStart().length));
          // More rows of a heading stand below its words.
          const allowed = entry.kind === 'block' ? [2, 2 + CLAW_COLUMNS] : [0, 2];
          assert.ok([...indents].every((indent) => allowed.includes(indent)), `${entry.kind} at ${width}:\n${ui.frame()}`);
          assert.ok(unboxed(ui.frame()).includes(words), 'nothing is lost');
        }
      }
    });

    it('a scan lists the five most severe findings with their whole places while somebody is typing', async () => {
      const { ui, services, until } = await app();
      let release: () => void = () => undefined;
      services.scanGate = new Promise<void>((resolve) => {
        release = resolve;
      });
      await ui.submit('/scan');
      await until('Reading the code');
      await ui.type('/coverage');
      release();
      await until('The results are ready: type /findings to read them.');
      const text = unboxed(ui.frame());
      const block = text.slice(text.indexOf('Scan of project'), text.indexOf('Scan s-fake-1 took'));
      const shown = ui.frame().slice(ui.frame().indexOf('Scan of project'), ui.frame().indexOf('Scan s-fake-1 took'));
      assert.deepEqual(badged(shown), ['HK-0004 CRITICAL', 'HK-0006 CRITICAL', 'HK-0005 HIGH', 'HK-0002 MEDIUM', 'HK-0007 MEDIUM']);
      assert.ok(block.includes('and 3 more: /findings lists them all.'));
      assert.ok(block.indexOf('8 findings: 2 critical, 1 high, 2 medium, 2 low, 1 info.') < block.indexOf('HK-0004'), block);
      assert.ok(block.replace(/\s/g, '').includes(`${PATH}:103`), block);
      assertFits(ui.frame(), columns);
    });

    it('the findings list and the detail cut nothing and fit the terminal', async () => {
      const { ui, until, live } = await app();
      await ui.submit('/scan');
      await until('Enter read it');
      const shown: number[] = [];
      for (let i = 0; i < 8; i += 1) {
        const frame = live();
        assertFits(frame, columns, rows);
        assert.doesNotMatch(frame, /…/);
        const packed = frame.replace(/[\s│▌]/g, '');
        const selected = frame.slice(frame.indexOf('▌'));
        const number = Number(/Finding\s+number (\d)/.exec(unboxed(selected))?.[1]);
        assert.ok(packed.includes(`${PATH}:${99 + number}`), `finding ${number} shows its place:\n${frame}`);
        assert.ok(packed.includes(`HK-000${number}`), frame);
        assert.match(unboxed(frame), new RegExp(`${i + 1} of 8`));
        shown.push(number);
        await ui.type(KEYS.down);
      }
      assert.deepEqual(shown, [4, 6, 5, 2, 7, 1, 8, 3], 'the severest first');
      await ui.type('g');
      await ui.type(KEYS.enter);
      let detail = '';
      for (let i = 0; i < 40; i += 1) {
        const frame = live();
        assertFits(frame, columns, rows);
        assert.doesNotMatch(frame, /…/);
        detail += ` ${unboxed(frame)}`;
        await ui.type(KEYS.down, 15);
      }
      assert.match(detail, /hippopotamus/);
      assert.match(detail, /How to fix it/);
      assert.ok(detail.replace(/\s/g, '').includes(`${PATH}:103`));
      await ui.type('e');
      detail = '';
      for (let i = 0; i < 40; i += 1) {
        assertFits(live(), columns, rows);
        detail += ` ${unboxed(live())}`;
        await ui.type(KEYS.down, 15);
      }
      assert.match(detail, /precision: unmeasured/);
    });

    it('the command menu says what every command does and what the chosen one takes', async () => {
      const { ui, live } = await app();
      await ui.type('/');
      for (let i = 0; i < listedCommands(NO_MODEL_FEATURES).length; i += 1) {
        const { name, summary, args } = listedCommands(NO_MODEL_FEATURES)[i] ?? assert.fail();
        const text = live().replace(/\s/g, '');
        assert.ok(text.includes(`▌/${name}${summary}${args === '' ? '' : `/${name}${args}`}`.replace(/\s/g, '')), `/${name}:\n${ui.frame()}`);
        if (columns >= 80) assert.ok(!text.includes('…'), ui.frame());
        assertFits(ui.frame(), columns);
        assertFits(live(), columns, rows);
        await ui.type(KEYS.down);
      }
    });

    it('help keeps commands apart from their descriptions', async () => {
      const { ui, until } = await app();
      await ui.submit('/help');
      await until('An empty report does not mean the code is secure');
      assertFits(ui.frame(), columns);
      const help = unboxed(ui.frame().slice(ui.frame().indexOf('Commands')));
      for (const command of listedCommands(NO_MODEL_FEATURES)) {
        assert.ok(help.includes(`/${command.name}${command.args ? ` ${command.args}` : ''} ${command.summary}`), `${command.name}: ${help}`);
      }
    });
  });
}

describe('the rows of a question', () => {
  /** What stands in the box at every width: no row begins with the space between two words. A key has a column on each side of it. */
  const beginsWithWords = (name: string, draw: (columns: number) => ReactElement, keys: string[] = []): void => {
    it(name, async () => {
      for (let columns = 36; columns <= 100; columns += 1) {
        const ui = renderForTest(draw(columns), columns, 40);
        opened.push(ui);
        await settle(5);
        for (const key of keys) await ui.type(key, 5);
        assertFits(ui.frame(), columns);
        for (const line of ui.frame().split('\n')) assert.doesNotMatch(line, /^│ {2}(?!\S+ {2})\S/, `${columns} columns:\n${ui.frame()}`);
        ui.unmount();
      }
    });
  };
  const nothing = (): void => undefined;

  for (const [what, height] of [['changes', 40], ['changes, in a low window', 13]] as const) {
    beginsWithWords(`that asks before something ${what}`, (columns) => (
      <ConfirmPrompt
        review={{
          title: 'Write the file for your agent, and start it in the folder that was scanned?',
          lines: [
            'HunterKai writes /home/you/projects/tea-shop/hunterkai-fixes.md: 6 findings (2 critical, 2 high, 2 medium) with lines of your code. Secrets that it recognised are masked.',
            'Your agent works through that file. Do not commit it: it lists weaknesses of your code.',
          ],
          question: 'Go on with all of this?',
          yes: 'write the file and start your agent',
          no: 'go back',
        }}
        columns={columns}
        height={height}
        onAnswer={nothing}
      />
    ));
  }
  beginsWithWords('for the reason of a dismissal', (columns) => (
    <DismissScreen view={{ finding: { id: 'HK-0002', severity: 'critical', title: 'SQL injection: request data reaches a query', place: 'app/routes/orders.py:120', word: 'possible' } }} columns={columns} onReason={() => undefined} onBack={nothing} />
  ));
  beginsWithWords('for the agent that gets the findings', (columns) => (
    <HandoverScreen
      view={{
        title: 'Give 6 findings to your coding agent',
        about: 'It gets a file with the lines of code, why each one matters, and how to fix it. Nothing is written or started before you say yes.',
        count: 6,
        agents: [{ host: 'codex', label: 'Codex' }],
        notes: ['Not found on this computer: Claude Code, Cursor.', 'HunterKai starts an agent only in a folder you trust, so it asks about that first.'],
      }}
      columns={columns}
      onChoose={nothing}
      onBack={nothing}
    />
  ));
  for (const [step, keys] of [['on the first screen', []], ['about trust', [KEYS.enter]], ['about the use', [KEYS.enter, KEYS.enter]], ['at the end', [KEYS.enter, KEYS.enter, '1']]] as const) {
    beginsWithWords(`of the setup ${step}`, () => {
      const services = new FakeServices();
      return <SetupScreen services={services} settings={services.settings} features={NO_MODEL_FEATURES} firstRun={false} onComplete={nothing} onCancel={nothing} />;
    }, [...keys]);
  }
});

describe('the input box', () => {
  it('and what stands below it begin their rows with a word at every width', () => {
    const next = nextStep({ scan: 'done', findings: 6, giving: 'give them to your coding agent', nothingChecked: false, outdated: false, agentIsWorking: true, again: { command: '/scan', does: 'scan this folder again' } });
    for (let columns = 30; columns <= 100; columns += 1) {
      const ui = renderForTest(
        <InputBox
          onSubmit={() => undefined}
          suggestions={() => []}
          history={new InputHistory()}
          onEscape={() => undefined}
          onInterrupt={() => undefined}
          isActive
          placeholder={`Press Enter to ${next.enter.does}, or type / for commands`}
          next={next}
        />,
        columns,
        24,
      );
      opened.push(ui);
      const frame = ui.frame();
      assertFits(frame, columns);
      const [, ...lines] = frame.trimEnd().split('\n');
      const end = lines.findIndex((line) => line.startsWith('╰'));
      for (const line of lines.slice(0, end)) assert.match(line, /^│ (?:>| ) \S/, `${columns} columns:\n${frame}`);
      // A long description goes on below its own first word.
      const below = lines.slice(end + 1);
      const wide = Math.max('Enter'.length, ...next.others.map(({ command }) => command.length)) + 4;
      for (const line of below) assert.ok(line.search(/\S/) === wide || /^ {2}(?:Enter|\/)/.test(line), `${columns} columns:\n${frame}`);
      for (const { does } of next.others) assert.ok(below.map((line) => line.trim()).join(' ').includes(does), frame);
      ui.unmount();
    }
  });
});

describe('a small window', () => {
  it('keeps what can be done with the findings on the list', async () => {
    const services = new FakeServices();
    const controller = new AppController(services, { version: '0.1.0', features: NO_MODEL_FEATURES });
    const ui = renderForTest(<App controller={controller} services={services} />, 60, 16);
    opened.push(ui);
    await controller.start();
    await settle();
    await ui.submit('/scan');
    await waitUntil(() => ui.frame().includes('Enter read it'), () => ui.frame());
    const list = openScreen(ui.frame());
    for (const key of ['a give the first 3 to your coding agent', 'w save as a file', 'd dismiss', 's scan again', 'Esc close']) assert.ok(list.includes(key), list);
    assertFits(list, 60, 16);
  });
});

describe('findings in a list', () => {
  const summary = { id: 'HK-0002', severity: 'critical' as const, title: 'SQL injection: request data reaches a query', place: 'src/db.js:7', word: 'possible' };
  const rowsAt = (width: number): string[] => listRows(summary, listLayout([summary], width)).map((row) => row.map(({ text }) => text).join('').trim());

  it('takes one row where everything fits, and rows for the title and the place where not', () => {
    assert.deepEqual(rowsAt(90), ['CRITICAL   SQL injection: request data reaches a query  src/db.js:7  possible  HK-0002']);
    assert.deepEqual(rowsAt(70), ['CRITICAL   SQL injection: request data reaches a query', 'src/db.js:7 · possible · HK-0002']);
    assert.equal(rowsAt(30)[0], 'CRITICAL', 'the title starts below on a narrow terminal');
  });

  it('are ordered by severity, and by the engine within one', () => {
    const list = manyFindings();
    assert.deepEqual(mostSevere(list, 3).map((f) => f.id), ['HK-0004', 'HK-0006', 'HK-0005']);
    assert.equal(list[0]?.id, 'HK-0001', 'the list itself keeps its order');
    assert.equal(mostSevere(list, 50).length, 8);
  });
});

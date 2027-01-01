/**
 * The first screen of the setup: what HunterKai does and what it never does. On a first start it is the
 * first thing a person sees of the app, so it stands alone, begins with the logo where the window has
 * room for it, and asks the one question that matters then.
 *
 * @module
 */

import { Box, Text, useIsScreenReaderEnabled, useStdout } from 'ink';
import type { ReactNode } from 'react';

import { usesOwnModel, type AppFeatures } from '../features.js';
import { keyRows, type KeyHint } from '../tui/key-hints.js';
import { Heading, LOGO_COLUMNS, LOGO_HEIGHT, Logo, PUBLISHER, useStrokes } from '../tui/logo.js';
import { HOLDS_RECORDS } from '../tui/scan-words.js';
import { mayAnimate } from '../tui/terminal.js';
import { FRAME_COLUMNS, exactRows, readingRows, textWidth } from '../tui/text-rows.js';
import { theme } from '../tui/theme.js';
import { SelectList, Words, listRows, useColumns, useContinue, useRows, type SelectItem } from '../tui/widgets.js';
import { SETUP_NOTICE } from '../update/news.js';
import { Keys } from './keys.js';

const TITLE = 'Welcome to HunterKai';
const TITLE_ROWS = 1;
const WHAT_IT_DOES =
  'HunterKai looks for security weaknesses in Python and JavaScript/TypeScript code: places where outside data ' +
  'reaches a dangerous call, and risky lines.';
const CAVEAT = 'An empty report does not mean the code is secure.';
/** Before each point of a list. */
const POINT = '  • ';

const START_KEYS: readonly KeyHint[] = [
  { key: 'Enter', does: 'start' },
  { key: 'Esc', does: 'skip setup' },
];
const CHOICE_KEYS: readonly KeyHint[] = [
  { key: 'Enter', does: 'choose' },
  { key: '↑↓', does: 'move' },
  { key: 'Esc', does: 'skip' },
];

/** What it does and never does, as far as it is not the same for every version of the app. */
function points(features: AppFeatures, asksForUpdates: boolean): string[] {
  return [
    'It never runs, builds, installs or imports the code it scans.',
    'It sends no telemetry, and a scan makes no network call.',
    usesOwnModel(features)
      ? 'It works offline by default. A model is used only if you add your own key, a local model, or your agent.'
      : 'This app works offline and calls no model. If you connect your agent, it uses its own model and sends what it reads to its own provider.',
    ...(asksForUpdates ? [SETUP_NOTICE] : []),
  ];
}

/** What a person answers on a first start. */
export type FirstAnswer = 'scan' | 'later' | 'settings';

/** Props of [`Welcome`]. */
export interface WelcomeProps {
  features: AppFeatures;
  /** HunterKai asks npm once a day for newer versions, so this screen says it. */
  asksForUpdates: boolean;
  /** What could not be read, escaped. */
  error?: string | undefined;
  /** Enter, when nothing is asked here. */
  onStart: () => void;
  onLeave: () => void;
  /** Set on a first start. */
  first?: {
    /** The folder, escaped. */
    readonly folder: string;
    /** It cannot be scanned as a whole, because the records of HunterKai lie in it. */
    readonly holdsRecords: boolean;
    readonly onAnswer: (answer: FirstAnswer) => void;
  };
}

/** The first screen of the setup. On a first start it has no frame of its own to stand in. */
export function Welcome({ features, asksForUpdates, error, onStart, onLeave, first }: WelcomeProps): ReactNode {
  const about = points(features, asksForUpdates);
  const text = (
    <>
      <Words>{WHAT_IT_DOES}</Words>
      {about.map((point) => (
        <Box key={point}>
          <Text>{POINT}</Text>
          <Words indent={POINT.length}>{point}</Words>
        </Box>
      ))}
      <Words>{CAVEAT}</Words>
      {error ? <Words color={theme.warning}>{error}</Words> : null}
    </>
  );
  if (first === undefined) return <Before text={text} onStart={onStart} onLeave={onLeave} />;
  return (
    <FirstStart about={[WHAT_IT_DOES, CAVEAT, ...(error ? [error] : [])]} points={about} first={first} onLeave={onLeave}>
      {text}
    </FirstStart>
  );
}

/** Before the questions of the setup, when a person opens it again. */
function Before({ text, onStart, onLeave }: { text: ReactNode; onStart: () => void; onLeave: () => void }): ReactNode {
  const columns = useColumns();
  useContinue(onStart, onLeave);
  return (
    <Box flexDirection="column">
      <Heading width={columns - FRAME_COLUMNS}>{TITLE}</Heading>
      {text}
      <Keys hints={START_KEYS} />
    </Box>
  );
}

interface FirstStartProps {
  /** The texts and the points, to know how many rows they take. */
  about: readonly string[];
  points: readonly string[];
  first: NonNullable<WelcomeProps['first']>;
  onLeave: () => void;
  children: ReactNode;
}

function FirstStart({ about, points: listed, first: { folder, holdsRecords, onAnswer }, onLeave, children }: FirstStartProps): ReactNode {
  const columns = useColumns();
  const rows = useRows();
  const { stdout } = useStdout();
  const readAloud = useIsScreenReaderEnabled();
  const width = columns - FRAME_COLUMNS;
  const where = exactRows(`Folder: ${folder}`, width, '');
  const question = holdsRecords ? HOLDS_RECORDS : 'Scan this folder now?';
  const items: Array<SelectItem<FirstAnswer>> = [
    ...(holdsRecords
      ? [{ value: 'later' as const, label: 'Continue' }]
      : [
          { value: 'scan' as const, label: 'Scan now', hint: 'this changes nothing in the folder' },
          { value: 'later' as const, label: 'Not now', hint: 'to scan another folder, type /scan and its path' },
        ]),
    { value: 'settings', label: 'Look at the settings first' },
  ];

  const high = (text: string, indent = 0): number => readingRows(text, width - indent).length;
  const sum = (all: readonly number[]): number => all.reduce((a, b) => a + b, 0);
  const words = sum([TITLE_ROWS, ...about.map((text) => high(text)), ...listed.map((point) => high(point, POINT.length)), where.length, high(question), keyRows(CHOICE_KEYS, width).length]);
  // The screen is drawn again with every key, so all of it has to stand above the row the cursor waits on.
  let free = rows - 1 - words;
  const brief = listRows(items, columns) > free;
  free -= listRows(items, columns, brief);
  /** Whether `wanted` rows are left, and take them. */
  const take = (wanted: number): boolean => {
    if (free < wanted) return false;
    free -= wanted;
    return true;
  };
  const large = columns >= LOGO_COLUMNS && take(LOGO_HEIGHT + 1);
  const [air, top, afterTitle, beforeKeys] = [take(1), take(1), take(1), take(1)].map(Number);
  const strokes = useStrokes(large && mayAnimate(stdout as { isTTY?: boolean }, readAloud));
  const beside = textWidth(TITLE) + 2 * FRAME_COLUMNS + textWidth(PUBLISHER) <= width;
  return (
    <Box flexDirection="column" marginTop={top}>
      {large ? (
        <Box marginBottom={1}>
          <Logo large strokes={strokes} />
        </Box>
      ) : null}
      <Box flexDirection="column" paddingX={FRAME_COLUMNS / 2}>
        <Box justifyContent="space-between" width={Math.min(width, LOGO_COLUMNS - FRAME_COLUMNS / 2)} marginBottom={afterTitle}>
          <Heading width={width}>{TITLE}</Heading>
          {beside ? <Text dimColor>{PUBLISHER}</Text> : null}
        </Box>
        {children}
        <Box flexDirection="column" marginTop={air}>
          <Text>{where.join('\n')}</Text>
          {holdsRecords ? <Words color={theme.warning}>{question}</Words> : <Words bold>{question}</Words>}
          <SelectList<FirstAnswer> items={items} onSelect={onAnswer} onCancel={onLeave} brief={brief} />
          <Keys hints={CHOICE_KEYS} air={beforeKeys} />
        </Box>
      </Box>
    </Box>
  );
}

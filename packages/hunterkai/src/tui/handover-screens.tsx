/**
 * The screens of a hand-over: who gets the findings, and what became of them afterwards.
 *
 * @module
 */

import { Box, Text, useInput } from 'ink';
import { useMemo, useState, type ReactNode } from 'react';

import { Keys, useAir } from '../onboarding/keys.js';
import type { ComparisonView, HandoverTarget, HandoverView } from './app-controller.js';
import { AskingFrame } from './asking-screen.js';
import { detailRows } from './detail-rows.js';
import { DetailText } from './detail-text.js';
import { KeyHints, keyRows, type KeyHint } from './key-hints.js';
import { isEnter } from './line-editor.js';
import { Heading } from './logo.js';
import { AIRY_ROWS, HeadingLines, MARGIN_ROWS, ReadingScreen, headingRows } from './reading-screen.js';
import { FRAME_COLUMNS, MIN_ROW_WIDTH } from './text-rows.js';
import { SelectList, Words, type SelectItem } from './widgets.js';

/** Props of [`HandoverScreen`]. */
export interface HandoverScreenProps {
  view: HandoverView;
  columns: number;
  onChoose: (target: HandoverTarget) => void;
  onBack: () => void;
  isActive?: boolean;
}

/** Choose the agent that gets the findings, or only have the file written. */
export function HandoverScreen({ view, columns, onChoose, onBack, isActive = true }: HandoverScreenProps): ReactNode {
  const air = useAir();
  const items: Array<SelectItem<HandoverTarget | 'back'>> = [
    ...view.agents.map(({ host, label }) => ({ value: host, label: `${label}: start it here with ${view.count === 1 ? 'this finding' : 'these findings'}` })),
    { value: 'file' as const, label: view.agents.length > 0 ? 'No agent now: only write the file' : 'Write the file for your agent' },
    { value: 'back' as const, label: 'Back' },
  ];
  return (
    <AskingFrame>
      <Heading width={Math.max(MIN_ROW_WIDTH, columns - FRAME_COLUMNS)}>{view.title}</Heading>
      <Box height={air} />
      <Words>{view.about}</Words>
      <Text> </Text>
      <SelectList items={items} onSelect={(value) => (value === 'back' ? onBack() : onChoose(value))} onCancel={onBack} isActive={isActive} />
      {view.notes.length > 0 ? <Text> </Text> : null}
      {view.notes.map((note, i) => (
        <Words key={i}>{note}</Words>
      ))}
      <Keys hints={[{ key: 'Enter', does: 'choose' }, { key: '↑↓', does: 'move' }, { key: 'Esc', does: 'back' }]} />
    </AskingFrame>
  );
}

/** Props of [`ComparisonScreen`]. */
export interface ComparisonScreenProps {
  view: ComparisonView;
  columns: number;
  height: number;
  actions: {
    close: () => void;
    readFindings: () => void;
    handOver: () => void;
    scanAgain: () => void;
    command: (text: string) => void;
  };
  isActive?: boolean;
}

/** What became of the findings that were handed over. */
export function ComparisonScreen({ view, columns, height, actions, isActive = true }: ComparisonScreenProps): ReactNode {
  const width = Math.max(MIN_ROW_WIDTH, columns - FRAME_COLUMNS);
  const [scroll, setScroll] = useState(0);
  const airy = height >= AIRY_ROWS;
  const margin = height >= MARGIN_ROWS ? 1 : 0;
  const lines = useMemo(() => detailRows(view.lines, width, airy), [view.lines, width, airy]);
  const head = headingRows(view.summary, '', width);
  const given = view.lessSure === 0 ? 'what is left' : view.open === 1 ? 'the one to read first' : `the ${view.open} to read first`;
  const next: KeyHint[] = view.fromList
    ? view.open > 0 ? [{ key: 'a', does: `give ${given} to your coding agent` }] : []
    : view.open > 0 ? [{ key: 'Enter', does: 'read what is left' }, { key: 'a', does: 'hand over again' }] : [{ key: 'Enter', does: 'see the list' }];
  const keysWith = (more: KeyHint[]): KeyHint[][] =>
    keyRows([...next, { key: 's', does: 'scan again' }, ...more, { key: 'Esc', does: view.fromList ? 'back to the list' : 'close' }], width, height >= 14 ? 3 : 1);
  // The row below the head and the one with the place in the text are there in every window.
  const roomAbove = (rows: KeyHint[][]): number => Math.max(3, height - 2 - 2 * margin - head.length - rows.length);
  let keys = keysWith([]);
  if (lines.length > roomAbove(keys)) keys = keysWith([{ key: '↑↓', does: 'scroll' }]);
  const room = roomAbove(keys);
  const most = Math.max(0, lines.length - room);
  const from = Math.min(scroll, most);
  const visible = lines.slice(from, from + room);

  useInput(
    (input, key) => {
      if (key.ctrl || (key.meta && !key.escape)) return;
      if (input.startsWith('/')) actions.command(input);
      else if (key.escape || input === 'q' || key.leftArrow) {
        if (view.fromList) actions.readFindings();
        else actions.close();
      } else if (key.downArrow || input === 'j') setScroll(Math.min(from + 1, most));
      else if (key.upArrow || input === 'k') setScroll(Math.max(from - 1, 0));
      else if (key.pageDown || input === ' ') setScroll(Math.min(from + room, most));
      else if (key.pageUp) setScroll(Math.max(from - room, 0));
      else if (input === 'a' && view.open > 0) actions.handOver();
      else if (input === 's') actions.scanAgain();
      else if (isEnter(input, key)) actions.readFindings();
    },
    { isActive },
  );

  return (
    <ReadingScreen margin={margin}>
      <HeadingLines rows={head} />
      <Text> </Text>
      <DetailText rows={visible} />
      <Text dimColor>{from + visible.length < lines.length ? `↓ more: rows ${from + 1}-${from + visible.length} of ${lines.length}` : ' '}</Text>
      <KeyHints rows={keys} />
    </ReadingScreen>
  );
}

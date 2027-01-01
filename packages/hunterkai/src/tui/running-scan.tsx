/**
 * A scan while it runs: its stages, how far the engine says it is, and the time that has passed.
 *
 * Only the clock and the claw mark move by themselves. The bar fills with what the engine has counted.
 * Where it counts nothing, the claw mark runs along the bar, and no number says how much is left.
 *
 * @module
 */

import { Box, Text, useAnimation, useStdout } from 'ink';
import type { ReactNode } from 'react';

import { KeyHints, keyRows } from './key-hints.js';
import { CLAW, CLAW_COLUMNS, Heading } from './logo.js';
import { clockWords, scanStages, shareDone, type RunningScan, type ScanStage } from './scan-words.js';
import { FRAME_COLUMNS, readingRows, textWidth } from './text-rows.js';
import { theme } from './theme.js';

/** Most columns it takes: a longer bar says no more. */
const MOST_COLUMNS = 96;
/** Rows below it: the box to type in, the status bar at its highest, and the row that the cursor waits on. */
const ROWS_BELOW = 7;
/** Rows that the menu of the commands can take besides. */
const MENU_ROWS = 12;
/** Milliseconds from one picture to the next while something moves by itself. */
export const PICTURE_MS = 125;
/** Columns the claw mark goes on from one picture to the next. */
const STRIDE = 2;
/** Columns of the percentage beside the bar, with the space before it. */
const PERCENT_COLUMNS = 6;
/** Where the counts of the stages begin, behind their words. */
const COUNT_COLUMN = 26;

const MARKS: Readonly<Record<ScanStage['state'], string>> = { finished: '√ ', running: '■ ', waiting: '· ' };
/** Columns of a mark and the space after it. */
const MARK_COLUMNS = 2;

/** The words of a stage and what follows them: its count, below those of the other stages where there is room. */
function stageText({ words, count }: ScanStage, width: number): readonly [string, string] {
  if (count === undefined) return [words, ''];
  const gap = Math.max(2, COUNT_COLUMN - textWidth(words));
  return [words, `${' '.repeat(textWidth(words) + gap + textWidth(count) <= width ? gap : 2)}${count}`];
}

/** Rows that a stage takes at `width`. */
function stageHeight(stage: ScanStage, width: number): number {
  return readingRows(stageText(stage, width - MARK_COLUMNS).join(''), width - MARK_COLUMNS).length;
}

function Stage({ stage, width }: { stage: ScanStage; width: number }): ReactNode {
  const { state } = stage;
  const [words, count] = stageText(stage, width - MARK_COLUMNS);
  const colour = state === 'finished' ? theme.success : state === 'running' ? theme.accent : undefined;
  return (
    <Box>
      <Box flexShrink={0}>
        <Text color={colour} dimColor={state === 'waiting'}>
          {MARKS[state]}
        </Text>
      </Box>
      <Text dimColor={state === 'waiting'} bold={state === 'running'}>
        {words}
        <Text bold={false} dimColor={state !== 'running'}>
          {count}
        </Text>
      </Text>
    </Box>
  );
}

/** The bar: full as far as the engine has counted, or with the claw mark at `step` of its way. */
function Track({ share, step, width }: { share: number | undefined; step: number; width: number }): ReactNode {
  const track = (columns: number): ReactNode => <Text color={theme.muted}>{'░'.repeat(Math.max(0, columns))}</Text>;
  if (share !== undefined) {
    const full = Math.floor(share * width);
    return (
      <Text wrap="truncate-end">
        <Text color={theme.brand}>{'█'.repeat(full)}</Text>
        {track(width - full)}
        <Text bold>{`${Math.floor(share * 100)}%`.padStart(PERCENT_COLUMNS)}</Text>
      </Text>
    );
  }
  // It comes in stroke by stroke on the left, and leaves in the same way on the right.
  const at = ((step * STRIDE) % (width + CLAW.length)) - CLAW.length + 1;
  const strokes = CLAW.slice(Math.max(0, -at), Math.max(0, width - at));
  return (
    <Text wrap="truncate-end">
      {track(at)}
      <Text bold color={theme.brand}>
        {strokes}
      </Text>
      {track(width - Math.max(0, at) - strokes.length)}
    </Text>
  );
}

/** Props of [`RunningScanView`]. */
export interface RunningScanViewProps {
  scan: RunningScan;
  /** Something stands in the box below, where the menu of the commands can open now. */
  typing: boolean;
}

/** The scan, on as many rows as the window has for it. In a low one it is what runs now, and not the list of the stages. */
export function RunningScanView({ scan, typing }: RunningScanViewProps): ReactNode {
  const window = useStdout().stdout as { columns?: number; rows?: number };
  const share = shareDone(scan);
  // The clock alone needs a picture every second, not eight.
  const { frame } = useAnimation({ interval: share === undefined ? PICTURE_MS : 1000 });
  const width = Math.min(window.columns || 80, MOST_COLUMNS + FRAME_COLUMNS) - FRAME_COLUMNS;
  // A window that is almost shut has no columns for the bar.
  const barWidth = Math.max(0, width - PERCENT_COLUMNS);
  const clock = clockWords(Date.now() - scan.startedAt);
  const title = `Hunting in ${scan.folder}`;
  const titleWidth = width - clock.length - 2;

  const stages = scanStages(scan);
  const head = readingRows(title, titleWidth - CLAW_COLUMNS).length;
  const list = stages.reduce((rows, stage) => rows + stageHeight(stage, width), 0);
  const room = (window.rows || 24) - ROWS_BELOW - (typing ? MENU_ROWS : 0);
  // The rows besides the heading and the stages: one above, the bar, the key, and an empty one between two parts.
  const airy = room >= head + list + 6;
  const whole = airy || room >= head + list + 3;
  const now = stages.findLast(({ state }) => state !== 'waiting');
  const gap = airy ? 1 : 0;
  // The box has no width of its own: when the window gets narrower, Ink draws the last picture on it before
  // this view makes another. The terminal breaks rows that are wider than the window, so the picture would
  // take more rows than Ink erases, and its top would stay on the screen.
  return (
    <Box flexDirection="column" marginTop={1} marginX={FRAME_COLUMNS / 2} maxWidth={MOST_COLUMNS}>
      <Box justifyContent="space-between">
        <Heading width={titleWidth}>{title}</Heading>
        <Box flexShrink={0}>
          <Text dimColor>{clock}</Text>
        </Box>
      </Box>
      <Box marginTop={gap}>
        <Track share={share} step={frame} width={barWidth} />
      </Box>
      <Box marginTop={gap} flexDirection="column">
        {(whole ? stages : now === undefined ? [] : [now]).map((stage) => (
          <Stage key={stage.words} stage={stage} width={width} />
        ))}
      </Box>
      {/* Esc clears the box first when something stands in it. */}
      {typing ? null : (
        <Box marginTop={gap} flexDirection="column">
          {scan.after === undefined ? <KeyHints rows={keyRows([{ key: 'Esc', does: 'stops the scan' }], width)} /> : <Text dimColor>{scan.after}</Text>}
        </Box>
      )}
    </Box>
  );
}

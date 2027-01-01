/**
 * The claw mark of HunterKai: small before every heading, and large, with the name beside it, where the
 * app begins.
 *
 * @module
 */

import { Box, Text, useAnimation } from 'ink';
import { useEffect, useState, type ReactNode } from 'react';

import { MIN_ROW_WIDTH, exactRows, onRows, readingRows, textWidth } from './text-rows.js';
import { theme } from './theme.js';
import { useRows } from './widgets.js';

/** The claw mark on one row. */
export const CLAW = '///';

/** Columns that the mark and the space after it take. What belongs to a heading can stand below its words. */
export const CLAW_COLUMNS = CLAW.length + 1;

/** Props of [`Heading`]. */
export interface HeadingProps {
  /** App text, or text from outside that is escaped already. */
  children: string;
  /** Columns for the heading, the mark included. */
  width: number;
}

/** A heading: the claw mark, and its words on as many rows as they need. */
export function Heading({ children, width }: HeadingProps): ReactNode {
  return (
    <Box>
      <Box flexShrink={0}>
        <Text bold color={theme.brand}>{`${CLAW} `}</Text>
      </Box>
      <Text bold>{onRows(children, Math.max(MIN_ROW_WIDTH, width - CLAW_COLUMNS))}</Text>
    </Box>
  );
}

const NAME = 'HunterKai';
/** Who makes it. */
export const PUBLISHER = 'by BountyKai';

/** The large logo, a row of it in each line: the strokes, and the two halves of the name. Half and full blocks stand in every terminal's font. */
const LOGO: ReadonlyArray<readonly [strokes: string, hunter: string, kai: string]> = [
  ['    ██   ██   ██', '██  ██ ██  ██ ██▄  ██ ██████ ██████ █████▄', '██ ▄█▀ ▄████▄ ██'],
  ['   ██   ██   ██ ', '██▄▄██ ██  ██ ████▄██   ██   ██▄▄▄  ██▄▄██', '███▀   ██  ██ ██'],
  ['  ██   ██   ██  ', '██▀▀██ ██  ██ ██ ▀███   ██   ██▀▀▀  ██▀██ ', '███▄   ██████ ██'],
  [' █▀   █▀   █▀   ', '██  ██ ▀████▀ ██   ██   ██   ██████ ██  ██', '██ ▀█▄ ██  ██ ██'],
];

/** Columns and rows of the large logo. */
export const LOGO_COLUMNS = 78;
export const LOGO_HEIGHT = LOGO.length;
/** Fewest rows of a window with room for it above what the app needs and what it says about the last scan. */
const LOGO_WINDOW_ROWS = 28;

/** Strokes of the claw mark. */
export const STROKES = CLAW.length;
/** Milliseconds from one picture to the next: eight in a second. */
export const PICTURE_MS = 125;

/** How many strokes of the claw mark there are to see: while `draws`, one more with every picture until all of them are there. */
export function useStrokes(draws: boolean): number {
  const [drawn, setDrawn] = useState(false);
  const isActive = draws && !drawn;
  const { frame } = useAnimation({ interval: PICTURE_MS, isActive });
  useEffect(() => {
    if (isActive && frame >= STROKES) setDrawn(true);
  }, [isActive, frame]);
  return isActive ? Math.min(frame, STROKES) : STROKES;
}

/** `row` of the large claw mark, with only its first `strokes`. */
function clawed(row: string, strokes: number): string {
  let at = 0;
  return row.replace(/█[█▀]/g, (mark) => ((at += 1) <= strokes ? mark : '  '));
}

/** The logo: large, or on one row. */
export function Logo({ large, strokes = STROKES }: { large: boolean; strokes?: number }): ReactNode {
  if (!large) {
    return (
      <Text bold>
        <Text color={theme.brand}>{`${CLAW.slice(0, strokes).padEnd(CLAW_COLUMNS)}`}</Text>
        {NAME}
      </Text>
    );
  }
  const colours = theme.logo;
  return (
    <Box flexDirection="column" aria-label={NAME}>
      {LOGO.map(([claw, hunter, kai], i) => (
        <Text key={claw} bold wrap="truncate-end">
          <Text color={colours[i]}>{` ${clawed(claw, strokes)}`}</Text>
          {`  ${hunter} `}
          <Text color={colours[i]}>{kai}</Text>
        </Text>
      ))}
    </Box>
  );
}

const SLOGAN = 'The security hunter for your code.';
const ABOUT = 'Engine-led security audit for Python and JavaScript/TypeScript.';
const PROMISES = 'Never runs the code it scans · no telemetry · scans offline by default';

/** Columns before the text of the first screen. */
const INDENT = 2;

/** What the app begins with. */
export interface Beginning {
  /** The version of the app, escaped. */
  readonly version: string;
  /** The folder it was opened in, escaped. */
  readonly folder: string;
}

/** Where everything stands in a window of `columns` by `rows`. */
function placed({ version, folder }: Beginning, columns: number, rows: number) {
  const width = Math.max(MIN_ROW_WIDTH, columns - INDENT);
  const where = exactRows(`Folder: ${folder}`, width, '');
  // The name of a folder that takes more rows takes them in the status bar too.
  const large = columns >= LOGO_COLUMNS && rows >= LOGO_WINDOW_ROWS + 2 * (where.length - 1);
  const by = `${version} · ${PUBLISHER}`;
  const room = Math.min(LOGO_COLUMNS, columns) - INDENT;
  // The short logo has the name on its row, and the version beside it.
  const name = large ? `${NAME} ${by}` : undefined;
  const beside = name !== undefined && textWidth(SLOGAN) + 2 + textWidth(name) <= room ? name : undefined;
  return {
    large,
    by,
    room,
    beside,
    slogan: readingRows(SLOGAN, width),
    about: readingRows(ABOUT, width),
    below: [...(name === undefined || beside !== undefined ? [] : readingRows(name, width)), ...readingRows(PROMISES, width), ...where],
  };
}

/** Rows that [`Start`] takes, the empty ones around it included. */
export function startHeight(beginning: Beginning, columns: number, rows: number): number {
  const { large, slogan, about, below } = placed(beginning, columns, rows);
  return 1 + (large ? LOGO_HEIGHT + 1 : 1) + slogan.length + about.length + below.length + 1;
}

/** Props of [`Start`]. */
export interface StartProps extends Beginning {
  columns: number;
  strokes?: number;
}

/** The top of the first screen: the logo, what HunterKai is, who makes it, and the folder it was opened in. */
export function Start({ columns, strokes, ...beginning }: StartProps): ReactNode {
  const { large, by, room, beside, slogan, about, below } = placed(beginning, columns, useRows());
  return (
    <Box flexDirection="column" marginY={1}>
      {large ? (
        <Box marginBottom={1}>
          <Logo large {...(strokes === undefined ? {} : { strokes })} />
        </Box>
      ) : (
        <Box paddingLeft={INDENT}>
          <Text wrap="truncate-end">
            <Logo large={false} {...(strokes === undefined ? {} : { strokes })} />
            <Text dimColor>{` ${by}`}</Text>
          </Text>
        </Box>
      )}
      <Box flexDirection="column" paddingLeft={INDENT}>
        <Box width={beside === undefined ? undefined : room} justifyContent="space-between">
          <Text bold>{slogan.join('\n')}</Text>
          {beside === undefined ? null : <Text dimColor>{beside}</Text>}
        </Box>
        <Text>{about.join('\n')}</Text>
        <Text dimColor>{below.join('\n')}</Text>
      </Box>
    </Box>
  );
}

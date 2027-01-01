/**
 * The status bar: the name of the app as a badge, repository, trust, mode, model and spend against the
 * cap (in a version of the app that calls a model), and scan state.
 *
 * @module
 */

import { Box, Text, useWindowSize } from 'ink';
import type { ReactNode } from 'react';

import { formatDollars } from '../onboarding/app-settings.js';
import type { ScanStatus, StatusView } from './app-controller.js';
import { countOf } from './finding-words.js';
import { CLAW } from './logo.js';
import { textWidth } from './text-rows.js';
import { theme } from './theme.js';

/** The scan part of the status bar. */
export function scanStatusText(scan: ScanStatus): string {
  switch (scan.state) {
    case 'looking':
      return 'looking for the last scan';
    case 'none':
      return 'no scan yet';
    case 'running':
      return 'scanning';
    case 'done':
      return `${scan.nothingChecked ? 'nothing checked' : countOf(scan.findings, 'finding')}${scan.incomplete === true ? ', not complete' : ''}${scan.when === undefined ? '' : ` (${scan.when})`}`;
    case 'failed':
      return 'last scan failed';
    case 'cancelled':
      return 'last scan cancelled';
  }
}

/** Spend against the cap, as measured ("$0.42 of $10.00"; "≤" marks a booked upper bound). */
export function spendText(status: StatusView): string {
  return `${status.spentIsUpperBound ? '≤' : ''}${formatDollars(status.spentUsd)} of ${formatDollars(status.capUsd)}`;
}

/** One part of the bar. */
interface StatusPart {
  key: string;
  /** A dim word before the text. */
  label?: string;
  text: string;
  color?: string | undefined;
  bold?: boolean;
}

const SEPARATOR = ' · ';

/** The badge before the first part: the name, or only the claw mark where the name does not fit. */
const BADGES = [' HUNTERKAI ', ` ${CLAW} `] as const;
/** Between the badge and the first part. */
const AFTER_BADGE = '  ';

function statusParts(status: StatusView): StatusPart[] {
  const parts: StatusPart[] = [
    { key: 'repository', text: status.repository, bold: true },
    { key: 'trust', text: status.trusted ? 'trusted' : 'untrusted', color: status.trusted ? theme.success : theme.warning },
    { key: 'mode', label: 'mode ', text: status.mode },
  ];
  if (status.usesOwnModel) {
    parts.push({ key: 'model', label: 'model ', text: status.model }, { key: 'spend', label: 'spent ', text: spendText(status) });
  }
  parts.push({ key: 'scan', text: scanStatusText(status.scan), color: scanColour(status.scan) });
  return parts;
}

function scanColour(scan: ScanStatus): string | undefined {
  switch (scan.state) {
    case 'running':
      return theme.accent;
    case 'failed':
      return theme.error;
    case 'done':
      return scan.incomplete === true ? theme.warning : undefined;
    default:
      return undefined;
  }
}

/** The parts of the bar on each of its rows, `before` columns of the first taken: a part that does not fit on a row starts the next one whole. */
function rowsOf(parts: readonly StatusPart[], width: number, before: number): StatusPart[][] {
  const rows: StatusPart[][] = [[]];
  let used = before;
  parts.forEach((part, i) => {
    const wide = textWidth(`${part.label ?? ''}${part.text}${i < parts.length - 1 ? SEPARATOR : ''}`);
    if (used > 0 && used + wide > width) {
      rows.push([]);
      used = 0;
    }
    rows.at(-1)?.push(part);
    used += wide;
  });
  return rows;
}

/**
 * The rows of the bar, and the badge before the first of them: the longest that costs no row as long as
 * there was no scan. What becomes of a scan never changes it, or the whole row would jump sideways. When
 * an earlier scan was made stands here only where it costs no row: a line above the box says it too.
 */
function statusRows(status: StatusView, columns: number): { badge: string | undefined; rows: StatusPart[][] } {
  const width = columns - 2;
  const { scan } = status;
  const laidOut = (state: ScanStatus, badge: string | undefined): StatusPart[][] =>
    rowsOf(statusParts({ ...status, scan: state }), width, badge === undefined ? 0 : textWidth(badge + AFTER_BADGE));
  const unscanned: ScanStatus = { state: 'none' };
  const badge = BADGES.find((name) => laidOut(unscanned, name).length <= laidOut(unscanned, undefined).length);
  const rows = laidOut(scan, badge);
  const undated = scan.state === 'done' && scan.when !== undefined ? laidOut({ ...scan, when: undefined }, badge) : rows;
  return { badge, rows: undated.length < rows.length ? undated : rows };
}

/** How many rows the bar takes at a width, for the screens that fill the rest of the terminal. */
export function statusBarHeight(status: StatusView, columns: number): number {
  return statusRows(status, columns).rows.length;
}

/**
 * One line below the input box. On a narrow terminal the parts wrap onto a second line whole,
 * instead of the last ones being cut off.
 */
export function StatusBar({ status }: { status: StatusView }): ReactNode {
  const { columns } = useWindowSize();
  const { badge, rows } = statusRows(status, columns);
  return (
    <Box paddingX={1} flexDirection="column">
      {rows.map((row, r) => (
        <Text key={r} wrap="truncate-end">
          {r === 0 && badge !== undefined ? <Text {...theme.keyHint}>{badge}</Text> : null}
          {r === 0 && badge !== undefined ? AFTER_BADGE : ''}
          {row.map((part, i) => (
            <Text key={part.key}>
              {part.label !== undefined ? <Text dimColor>{part.label}</Text> : null}
              <Text color={part.color} bold={part.bold === true}>
                {part.text}
              </Text>
              {r < rows.length - 1 || i < row.length - 1 ? <Text dimColor>{SEPARATOR}</Text> : null}
            </Text>
          ))}
        </Text>
      ))}
    </Box>
  );
}

/**
 * How bad findings are, to see at a glance: a badge for one, and a bar for each severity of many. The
 * word stands on the badge and before the bar, and the number after it, so nothing depends on a colour.
 *
 * @module
 */

import { Text } from 'ink';
import type { ReactNode } from 'react';

import type { Severity } from '../types.js';
import { SEVERITY_COLUMNS, badgeWords } from './finding-list.js';
import type { SeverityCount } from './finding-view.js';
import { badge } from './theme.js';

/** The badge of a finding. */
export function SeverityBadge({ severity }: { severity: Severity }): ReactNode {
  return <Text {...badge(severity)}>{badgeWords(severity)}</Text>;
}

/** Columns before the words, and between a word, its bar and its number. */
const GAP = 2;
/** Columns of a bar for one finding, where there are few of them, and of the longest bar. */
const COLUMNS_FOR_ONE = 7;
const MAX_BAR_COLUMNS = 56;

/** Columns of each bar on rows of `width`: in proportion to the counts, and never none. */
export function barColumns(counts: readonly SeverityCount[], width: number): number[] {
  const most = Math.max(1, ...counts.map(({ count }) => count));
  const room = Math.max(1, Math.min(MAX_BAR_COLUMNS, width - SEVERITY_COLUMNS - 3 * GAP - String(most).length));
  const forOne = Math.min(COLUMNS_FOR_ONE, room / most);
  return counts.map(({ count }) => Math.max(1, Math.round(count * forOne)));
}

/** A bar for each severity, one row each. Read aloud, the word and the number say all of it. */
export function SeverityBars({ counts, width }: { counts: readonly SeverityCount[]; width: number }): ReactNode {
  const columns = barColumns(counts, width);
  return counts.map(({ severity, count }, i) => (
    <Text key={severity} wrap="truncate-end">
      <Text bold>{`${' '.repeat(GAP)}${severity.toUpperCase().padEnd(SEVERITY_COLUMNS + GAP)}`}</Text>
      <Text color={badge(severity).backgroundColor} aria-hidden>
        {'█'.repeat(columns[i] ?? 1)}
      </Text>
      <Text bold>{`${' '.repeat(GAP)}${count}`}</Text>
    </Text>
  ));
}

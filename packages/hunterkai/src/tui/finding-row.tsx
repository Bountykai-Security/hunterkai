/**
 * The rows of a finding in a list, drawn: the badge, the title, and what stands beside or below it. The
 * chosen finding has a mark on each of its rows, a bold title and its place in the colour of the app.
 *
 * @module
 */

import { Text } from 'ink';
import type { ReactNode } from 'react';

import type { Severity } from '../types.js';
import { listLayout, listRows, type ListCell, type ListRow, type ListedFinding } from './finding-list.js';
import { SeverityBadge } from './severity.js';
import { theme } from './theme.js';
import { CHOSEN, NOT_CHOSEN } from './widgets.js';

/** Columns before the rows of a finding, for the mark of the chosen one. */
export const MARK_COLUMNS = CHOSEN.length;

function Cell({ cell, severity, chosen }: { cell: ListCell; severity: Severity; chosen: boolean }): ReactNode {
  switch (cell.role) {
    case 'badge':
      return <SeverityBadge severity={severity} />;
    case 'title':
      return <Text bold={chosen}>{cell.text}</Text>;
    case 'place':
      return (
        <Text color={chosen ? theme.accent : undefined} dimColor={!chosen}>
          {cell.text}
        </Text>
      );
    case 'aside':
      return <Text dimColor>{cell.text}</Text>;
  }
}

/** Props of [`FindingRow`]. */
export interface FindingRowProps {
  row: ListRow;
  severity: Severity;
  chosen?: boolean;
}

/** One row of a finding, with the mark before it. */
export function FindingRow({ row, severity, chosen = false }: FindingRowProps): ReactNode {
  return (
    <Text wrap="truncate-end">
      <Text color={theme.accent}>{chosen ? CHOSEN : NOT_CHOSEN}</Text>
      {row.map((cell, i) => (
        <Cell key={i} cell={cell} severity={severity} chosen={chosen} />
      ))}
    </Text>
  );
}

/** Findings of a list in which nothing is chosen, on rows of `width` columns. */
export function FindingRows({ findings, width }: { findings: readonly ListedFinding[]; width: number }): ReactNode {
  const layout = listLayout(findings, width - MARK_COLUMNS);
  return findings.flatMap((finding) => listRows(finding, layout).map((row, r) => <FindingRow key={`${finding.id}-${r}`} row={row} severity={finding.severity} />));
}

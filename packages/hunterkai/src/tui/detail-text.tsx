/**
 * The rows of a page to read, drawn.
 *
 * @module
 */

import { Text, type TextProps } from 'ink';
import type { ReactNode } from 'react';

import type { DetailRow, Piece } from './detail-rows.js';
import { badge, theme } from './theme.js';

function styleOf(piece: Piece): Omit<TextProps, 'children'> {
  switch (piece.look) {
    case 'badge':
      return badge(piece.severity);
    case 'claw':
      return { bold: true, color: theme.brand };
    case 'strong':
      return { bold: true };
    case 'small':
      return { dimColor: true };
    case 'place':
    case 'line':
      return { color: theme.accent };
    case 'danger':
      return { bold: true, color: theme.error };
    case 'remedy':
      return { color: theme.success };
    case 'warning':
      return { color: theme.warning };
    case 'plain':
      return {};
  }
}

/** Rows made by `detailRows`. */
export function DetailText({ rows }: { rows: readonly DetailRow[] }): ReactNode {
  return rows.map((row, r) => (
    <Text key={r} wrap="truncate-end">
      {row.length === 0
        ? ' '
        : row.map((piece, p) => (
            <Text key={p} {...styleOf(piece)}>
              {piece.text}
            </Text>
          ))}
    </Text>
  ));
}

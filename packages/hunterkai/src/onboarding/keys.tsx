/**
 * The keys of a screen of the setup, on its last rows, and the empty rows between its parts.
 *
 * @module
 */

import { Box } from 'ink';
import type { ReactNode } from 'react';

import { KeyHints, keyRows, type KeyHint } from '../tui/key-hints.js';
import { FRAME_COLUMNS } from '../tui/text-rows.js';
import { useColumns, useRows } from '../tui/widgets.js';

/** Empty rows between the parts of a screen: one, unless the window is small or its text long. */
export function useAir(): number {
  const [columns, rows] = [useColumns(), useRows()];
  return (rows >= 24 && columns >= 72) || rows >= 30 ? 1 : 0;
}

/** The keys. `air`: empty rows above them. */
export function Keys({ hints, air }: { hints: readonly KeyHint[]; air?: number }): ReactNode {
  const columns = useColumns();
  const room = useAir();
  return (
    <Box flexDirection="column" marginTop={air ?? room}>
      <KeyHints rows={keyRows(hints, columns - FRAME_COLUMNS)} />
    </Box>
  );
}

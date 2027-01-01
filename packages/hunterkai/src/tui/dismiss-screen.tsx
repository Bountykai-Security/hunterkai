/**
 * Why is a finding harmless? The question before a dismissal, because the reason is kept with it.
 *
 * @module
 */

import { Box, Text } from 'ink';
import type { ReactNode } from 'react';

import { Keys, useAir } from '../onboarding/keys.js';
import type { DismissView } from './app-controller.js';
import { AskingFrame } from './asking-screen.js';
import { FindingRows } from './finding-row.js';
import { Heading } from './logo.js';
import { FRAME_COLUMNS, MIN_ROW_WIDTH } from './text-rows.js';
import { TextField, Words } from './widgets.js';

/** Props of [`DismissScreen`]. */
export interface DismissScreenProps {
  view: DismissView;
  columns: number;
  /** Called with the reason; returns what is wrong with it. */
  onReason: (reason: string) => string | undefined;
  onBack: () => void;
  isActive?: boolean;
}

/** Ask for the reason of a dismissal. */
export function DismissScreen({ view, columns, onReason, onBack, isActive = true }: DismissScreenProps): ReactNode {
  const width = Math.max(MIN_ROW_WIDTH, columns - FRAME_COLUMNS);
  const air = useAir();
  return (
    <AskingFrame>
      <Heading width={width}>Why is this finding harmless?</Heading>
      <Box height={air} />
      <FindingRows findings={[view.finding]} width={width} />
      <Text> </Text>
      <Words>Dismissing closes a finding. It does not fix it, so read the code first. The reason is kept with it, for you and your team.</Words>
      <Box height={air} />
      <TextField placeholder="for example: the value is a constant, no outside data gets here" onSubmit={onReason} onCancel={onBack} isActive={isActive} />
      <Keys hints={[{ key: 'Enter', does: 'go on' }, { key: 'Esc', does: 'back' }]} />
    </AskingFrame>
  );
}

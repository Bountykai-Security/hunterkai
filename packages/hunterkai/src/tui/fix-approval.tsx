/**
 * Review of a proposed fix: the coloured diff and an explicit yes or no. Nothing but `y` applies
 * the change, and only after its last row was on screen; `n` and Esc reject it.
 *
 * @module
 */

import { useState, type ReactNode } from 'react';

import type { FixReview } from './app-controller.js';
import { diffReviewLines, diffStats } from './diff-view.js';
import { ReviewScreen, type ReviewLine } from './review-screen.js';

/** Props of [`FixApproval`]. */
export interface FixApprovalProps {
  review: FixReview;
  /** Columns of the terminal. */
  columns: number;
  /** Rows available. */
  height: number;
  onAnswer: (approved: boolean) => void;
  isActive?: boolean;
}

/** The review screen. */
export function FixApproval({ review, columns, height, onAnswer, isActive = true }: FixApprovalProps): ReactNode {
  const [answered, setAnswered] = useState(false);
  const summary: ReviewLine[] = review.summary === undefined ? [] : review.summary.split('\n').map((text) => ({ text, prose: true }));
  return (
    <ReviewScreen
      title={`Proposed fix for ${review.findingId} (${diffStats(review.diff)})`}
      lines={[{ text: `Finding: ${review.subject}` }, ...summary, { text: 'Written by the model. Read it before you apply it.', dim: true, prose: true }, ...diffReviewLines(review.diff)]}
      question="Apply this change to your files?"
      keys={[{ key: 'y', does: 'apply' }, { key: 'n', does: 'reject' }]}
      answered={answered}
      yesKeys="y"
      otherKeys="n"
      onKey={(key) => {
        setAnswered(true);
        onAnswer(key === 'y');
      }}
      columns={columns}
      height={height}
      isActive={isActive && !answered}
    />
  );
}

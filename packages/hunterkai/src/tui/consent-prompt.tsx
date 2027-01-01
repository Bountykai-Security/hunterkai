/**
 * Permission to send a fix request: before the chat engine sends a finding's code to a model, the
 * user sees where it goes, which files and how many lines, how many secrets were masked, what is
 * left out, and the upper bound of the call's cost, and can read exactly what will be sent.
 * Nothing but `y` or `a` sends it, after the last row of the open view was on screen; `n`, Esc and
 * Ctrl+C do not.
 *
 * @module
 */

import { useState, type ReactNode } from 'react';

import { formatDollars } from '../onboarding/app-settings.js';
import type { ConsentChoice, ConsentReview } from './app-controller.js';
import type { KeyHint } from './key-hints.js';
import { ReviewScreen, type ReviewLine } from './review-screen.js';

/** Props of [`ConsentPrompt`]. */
export interface ConsentPromptProps {
  review: ConsentReview;
  /** Columns of the terminal. */
  columns: number;
  /** Rows available. */
  height: number;
  onAnswer: (choice: ConsentChoice) => void;
  isActive?: boolean;
}

function plural(n: number, one: string, many = `${one}s`): string {
  return `${n} ${n === 1 ? one : many}`;
}

/** One line on what is sent: "42 lines from 2 files, 1 secret masked, 3214 bytes". */
export function consentSummary(review: ConsentReview): string {
  const masked = review.maskedSecrets > 0 ? `, ${plural(review.maskedSecrets, 'secret')} masked` : '';
  return `${plural(review.totalLines, 'line')} from ${plural(review.files.length, 'file')}${masked}, ${plural(review.bytes, 'byte')}`;
}

/** The cost line: an upper bound, or $0 for a local model. */
export function consentCost(review: ConsentReview): string {
  if (review.local) return `${formatDollars(0)} (a local model)`;
  if (review.worstCaseUsd === undefined) return 'within your spending cap (the chat engine gave no upper bound)';
  return `at most ${formatDollars(review.worstCaseUsd)} (upper bound, counted against your cap)`;
}

/** What the summary says, line by line: every file that is sent and every one that is not. */
function summaryLines(review: ConsentReview): ReviewLine[] {
  const lines: ReviewLine[] = [
    ...(review.subject === undefined ? [] : [{ text: `For:   ${review.subject}` }]),
    { text: `To:    ${review.destination}${review.local ? ' (a local model: the request stays on this machine)' : ''}` },
    { text: `Sends: ${consentSummary(review)}` },
    ...review.files.map((file) => ({
      text: `         ${file.path}  ${plural(file.lines, 'line')}${file.maskedSecrets > 0 ? `, ${plural(file.maskedSecrets, 'secret')} masked` : ''}`,
    })),
  ];
  if (review.excluded.length > 0) {
    lines.push({ text: 'Not sent:', dim: true });
    for (const item of review.excluded) lines.push({ text: `         ${item.path}${item.reason ? ` (${item.reason})` : ''}`, dim: true });
  }
  lines.push({ text: `Cost:  ${consentCost(review)}` });
  return lines;
}

/** The prompt. */
export function ConsentPrompt({ review, columns, height, onAnswer, isActive = true }: ConsentPromptProps): ReactNode {
  const [answered, setAnswered] = useState(false);
  const [viewing, setViewing] = useState(false);
  const answer = (choice: ConsentChoice): void => {
    setAnswered(true);
    onAnswer(choice);
  };
  const keys: KeyHint[] = [
    { key: 'y', does: 'send' },
    { key: 'a', does: 'send and remember for this repository and model' },
    { key: 'n', does: 'do not send' },
    ...(viewing ? [{ key: 'v', does: 'hide the request' }, { key: 'Esc', does: 'back' }] : [{ key: 'v', does: 'read exactly what is sent' }]),
  ];
  return (
    <ReviewScreen
      // Each view starts at its own top, with nothing read yet.
      key={viewing ? 'request' : 'summary'}
      title={viewing ? `Exactly what is sent for ${review.findingId} to ${review.destination}` : `Send a fix request for ${review.findingId}?`}
      lines={viewing ? review.requestLines.map((text) => ({ text })) : summaryLines(review)}
      question="Send this request?"
      keys={keys}
      answered={answered}
      yesKeys="ya"
      otherKeys="nv"
      onKey={(key) => {
        if (key === 'v') setViewing(!viewing);
        else if (key === 'escape' && viewing) setViewing(false);
        else answer(key === 'y' ? 'once' : key === 'a' ? 'remember' : 'no');
      }}
      columns={columns}
      height={height}
      isActive={isActive && !answered}
    />
  );
}

/**
 * Small widgets shared by setup and the main screen: text on whole rows, a selection list, a text
 * field, a masked field for keys, and a yes/no prompt.
 *
 * @module
 */

import { Box, Text, useInput, usePaste, useStdout } from 'ink';
import { useRef, useState, type ReactNode } from 'react';

import { applyEditKey, cleanInsert, editAtEnd, insertText, isEnter, splitAtEnter, type EditState } from './line-editor.js';
import { FRAME_COLUMNS, MIN_ROW_WIDTH, onRows, readingRows, textWidth } from './text-rows.js';
import { theme } from './theme.js';

/**
 * Columns of the terminal at the moment a widget is drawn. The app itself waits for a new size and then
 * draws all of them again: if every widget waited too, Node would warn of so many listeners in the
 * middle of the screen.
 */
export function useColumns(): number {
  const { columns } = useStdout().stdout as { columns?: number };
  return columns || 80;
}

/** Rows of the terminal at the moment a widget is drawn. */
export function useRows(): number {
  const { rows } = useStdout().stdout as { rows?: number };
  return rows || 24;
}

/** Stands before the chosen line of every list, so that the choice shows without colours too. */
export const CHOSEN = '▌ ';
/** Before the other lines. */
export const NOT_CHOSEN = ' '.repeat(CHOSEN.length);

/** Props of [`Words`]. */
export interface WordsProps {
  /** App text, or text from outside that is escaped already. */
  children: string;
  /** Columns that stand before the text on its rows. */
  indent?: number;
  bold?: boolean;
  dimColor?: boolean;
  color?: string | undefined;
}

/**
 * Text to read inside a framed screen, on rows that end between words. The terminal library would
 * begin a row with the space between two words when the row before it is full.
 */
export function Words({ children, indent = 0, ...style }: WordsProps): ReactNode {
  const columns = useColumns();
  return <Text {...style}>{onRows(children, Math.max(MIN_ROW_WIDTH, columns - FRAME_COLUMNS - indent))}</Text>;
}

/** One choice of a [`SelectList`]. Labels and hints are app text or escaped already. */
export interface SelectItem<T> {
  value: T;
  label: string;
  hint?: string;
  /** Shown but not selectable. */
  disabled?: boolean;
}

/** Props of [`SelectList`]. */
export interface SelectListProps<T> {
  items: ReadonlyArray<SelectItem<T>>;
  onSelect: (value: T) => void;
  onCancel?: () => void;
  initialIndex?: number;
  isActive?: boolean;
  /** Where the hints have no room beside the labels, show only that of the chosen line: for a window without room for all. */
  brief?: boolean;
}

/** Columns before a label: the mark, and the number. */
const LABEL_COLUMNS = 5;

/** How a list stands in a window: every hint beside its label, or, when one does not fit there, every hint below it. */
function listLayout<T>(items: ReadonlyArray<SelectItem<T>>, columns: number): { beside: boolean; below: number } {
  return {
    beside: items.every((item) => LABEL_COLUMNS + textWidth(item.label) + 2 + textWidth(item.hint ?? '') <= columns - FRAME_COLUMNS),
    below: Math.max(MIN_ROW_WIDTH, columns - FRAME_COLUMNS - LABEL_COLUMNS),
  };
}

/** Rows that a [`SelectList`] takes at most. */
export function listRows<T>(items: ReadonlyArray<SelectItem<T>>, columns: number, brief = false): number {
  const { beside, below } = listLayout(items, columns);
  const sum = (all: readonly number[]): number => all.reduce((a, b) => a + b, 0);
  const labels = sum(items.map((item) => readingRows(item.label, below).length));
  const hints = beside ? [] : items.map(({ hint }) => (hint === undefined ? 0 : readingRows(hint, below).length));
  return labels + (brief ? Math.max(0, ...hints) : sum(hints));
}

function firstEnabled<T>(items: ReadonlyArray<SelectItem<T>>, from: number, step: 1 | -1): number {
  const n = items.length;
  for (let k = 0; k < n; k++) {
    const i = (((from + step * k) % n) + n) % n;
    if (!items[i]?.disabled) return i;
  }
  return from;
}

/**
 * A vertical list of choices: arrows (or j/k) move, Enter chooses, a digit chooses that line,
 * Esc cancels.
 */
export function SelectList<T>({ items, onSelect, onCancel, initialIndex = 0, isActive = true, brief = false }: SelectListProps<T>): ReactNode {
  const columns = useColumns();
  const n = items.length;
  const [index, setIndex] = useState(() => (n === 0 ? 0 : firstEnabled(items, Math.min(Math.max(initialIndex, 0), n - 1), 1)));
  useInput(
    (input, key) => {
      if (n === 0) {
        if (key.escape) onCancel?.();
        return;
      }
      if (key.upArrow || input === 'k') setIndex((i) => firstEnabled(items, i - 1, -1));
      else if (key.downArrow || input === 'j') setIndex((i) => firstEnabled(items, i + 1, 1));
      else if (isEnter(input, key)) {
        const item = items[index];
        if (item && !item.disabled) onSelect(item.value);
      } else if (key.escape) onCancel?.();
      else if (/^[1-9][\r\n]*$/.test(input)) {
        const chosen = Number(input[0]) - 1;
        const item = items[chosen];
        if (item && !item.disabled) {
          setIndex(chosen);
          onSelect(item.value);
        }
      }
    },
    { isActive },
  );
  const { beside, below } = listLayout(items, columns);
  return (
    <Box flexDirection="column">
      {items.map((item, i) => {
        const selected = i === index;
        const look = { color: selected ? theme.accent : undefined, bold: selected, dimColor: item.disabled === true };
        return (
          <Box key={i} flexDirection={beside ? 'row' : 'column'}>
            <Box>
              <Box flexShrink={0}>
                <Text {...look}>{`${selected ? CHOSEN : NOT_CHOSEN}${i < 9 ? `${i + 1}. ` : '   '}`}</Text>
              </Box>
              <Text {...look}>{onRows(item.label, below)}</Text>
            </Box>
            {item.hint && (beside || selected || !brief) ? (
              <Box marginLeft={beside ? 2 : LABEL_COLUMNS} {...(beside ? {} : { width: below })}>
                <Text dimColor>{beside ? item.hint : onRows(item.hint, below)}</Text>
              </Box>
            ) : null}
          </Box>
        );
      })}
    </Box>
  );
}

/** The value of a field split around its cursor, for rendering. */
export function splitAtCursor(state: EditState): { before: string; at: string; after: string } {
  const chars = [...state.value];
  return {
    before: chars.slice(0, state.cursor).join(''),
    at: chars[state.cursor] ?? ' ',
    after: chars.slice(state.cursor + 1).join(''),
  };
}

/** A field's text with an inverse-video cursor; the placeholder shows when it is empty. */
export function FieldText({ state, placeholder, showCursor = true }: { state: EditState; placeholder?: string; showCursor?: boolean }): ReactNode {
  if (state.value.length === 0 && placeholder) {
    return (
      <Text>
        {showCursor ? <Text inverse>{placeholder.slice(0, 1)}</Text> : null}
        <Text dimColor>{showCursor ? placeholder.slice(1) : placeholder}</Text>
      </Text>
    );
  }
  const { before, at, after } = splitAtCursor(state);
  if (!showCursor) return <Text>{state.value}</Text>;
  return (
    <Text>
      {before}
      <Text inverse>{at === '\n' ? ' ' : at}</Text>
      {at === '\n' ? '\n' : ''}
      {after}
    </Text>
  );
}

/** Props of [`TextField`]. */
export interface TextFieldProps {
  initialValue?: string;
  placeholder?: string;
  /** Called with the value on Enter; return an error message to keep the field open. */
  onSubmit: (value: string) => string | undefined | void;
  onCancel?: () => void;
  isActive?: boolean;
  maxChars?: number;
}

/** A one-line text field. Enter submits, Esc cancels. */
export function TextField({ initialValue = '', placeholder, onSubmit, onCancel, isActive = true, maxChars = 2000 }: TextFieldProps): ReactNode {
  const columns = useColumns();
  const width = Math.max(MIN_ROW_WIDTH, columns - FRAME_COLUMNS - 2);
  const [state, setState] = useState<EditState>(() => editAtEnd(initialValue));
  const [error, setError] = useState<string | undefined>(undefined);
  const current = useRef(state);
  current.current = state;
  const change = (next: EditState): void => {
    current.current = next;
    setState(next);
    setError(undefined);
  };
  const submit = (): void => {
    const problem = onSubmit(current.current.value);
    if (typeof problem === 'string') setError(problem);
  };
  useInput(
    (input, key) => {
      if (key.return) {
        submit();
        return;
      }
      if (key.escape) {
        onCancel?.();
        return;
      }
      const [text = '', ...rest] = splitAtEnter(input);
      const next = applyEditKey(current.current, text, key, { maxChars, multiline: false });
      if (next) change(next);
      if (rest.length > 0) submit();
    },
    { isActive },
  );
  usePaste((text) => change(insertText(current.current, cleanInsert(text, false), maxChars)), { isActive });
  return (
    <Box flexDirection="column">
      <Box>
        <Box flexShrink={0}>
          <Text color={theme.accent}>{'> '}</Text>
        </Box>
        <FieldText state={state} {...(placeholder !== undefined ? { placeholder: onRows(placeholder, width) } : {})} showCursor={isActive} />
      </Box>
      {error ? <Words color={theme.warning}>{error}</Words> : null}
    </Box>
  );
}

/** Props of [`MaskedField`]. */
export interface MaskedFieldProps {
  /** Called with the secret on Enter; return an error message to keep the field open. */
  onSubmit: (secret: string) => string | undefined | void;
  onCancel?: () => void;
  isActive?: boolean;
}

/** Longest secret accepted (the configuration file allows 4096 characters). */
const MAX_SECRET_CHARS = 4096;
/** Most mask characters drawn. */
const MAX_MASK = 40;

/**
 * A field for a key: what is typed or pasted is never rendered, only one dot per character (up to
 * a bound) and the count. Esc cancels and forgets the value.
 */
export function MaskedField({ onSubmit, onCancel, isActive = true }: MaskedFieldProps): ReactNode {
  const secret = useRef('');
  const [length, setLength] = useState(0);
  const [error, setError] = useState<string | undefined>(undefined);
  const set = (value: string): void => {
    secret.current = value.slice(0, MAX_SECRET_CHARS);
    setLength([...secret.current].length);
    setError(undefined);
  };
  const submit = (): void => {
    const problem = onSubmit(secret.current);
    if (typeof problem === 'string') setError(problem);
  };
  useInput(
    (input, key) => {
      if (key.return) {
        submit();
        return;
      }
      if (key.escape) {
        secret.current = '';
        onCancel?.();
        return;
      }
      if (key.backspace || key.delete) {
        set([...secret.current].slice(0, -1).join(''));
        return;
      }
      if (key.ctrl && input === 'u') {
        set('');
        return;
      }
      if (key.ctrl || key.meta || key.upArrow || key.downArrow || key.leftArrow || key.rightArrow || key.tab) return;
      const [typed = '', ...rest] = splitAtEnter(input);
      const text = cleanInsert(typed, false).replace(/\s/g, '');
      if (text.length > 0) set(secret.current + text);
      if (rest.length > 0) submit();
    },
    { isActive },
  );
  usePaste((text) => set(secret.current + cleanInsert(text, false).replace(/\s/g, '')), { isActive });
  return (
    <Box flexDirection="column">
      <Box>
        <Text color={theme.accent}>{'> '}</Text>
        <Text>{'•'.repeat(Math.min(length, MAX_MASK))}</Text>
        {isActive ? <Text inverse> </Text> : null}
        <Text dimColor>{length > 0 ? `  (${length} characters, hidden)` : '  (hidden as you type)'}</Text>
      </Box>
      {error ? <Words color={theme.warning}>{error}</Words> : null}
    </Box>
  );
}

/** Said after a key that answers no question of [`useYesNo`]. */
export const ONLY_YES_OR_NO = 'Press y or n. Esc means no.';

/**
 * Calls `onAnswer(true)` on y and `onAnswer(false)` on n or Esc. Every other key, also Ctrl+Y, answers
 * nothing; `onOther` is told about it.
 */
export function useYesNo(onAnswer: (yes: boolean) => void, isActive = true, onOther?: () => void): void {
  useInput(
    (input, key) => {
      if (key.escape) onAnswer(false);
      else if (!key.ctrl && !key.meta && (input === 'y' || input === 'Y')) onAnswer(true);
      else if (!key.ctrl && !key.meta && (input === 'n' || input === 'N')) onAnswer(false);
      else onOther?.();
    },
    { isActive },
  );
}

/** Calls `onContinue` on Enter and `onBack` on Esc. */
export function useContinue(onContinue: () => void, onBack?: () => void, isActive = true): void {
  useInput(
    (input, key) => {
      if (isEnter(input, key)) onContinue();
      else if (key.escape) onBack?.();
    },
    { isActive },
  );
}

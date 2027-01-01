/**
 * The input box of the main screen: editing, slash-command autocomplete and history.
 *
 * Keys: Enter submits (or completes the highlighted command first), Tab completes, the up and down
 * arrows walk the suggestions when they are open and the history otherwise, Esc closes the
 * suggestions, stops what is running, or clears the box, and Ctrl+C clears the box before it asks
 * to exit. An Enter that arrives in one chunk with text counts where it stands in the chunk. Below
 * an empty box stands what to do next, and Enter does the first of it. As long as that is a menu, the
 * arrows choose in it and Enter does what is chosen; any other key goes to the box.
 *
 * @module
 */

import { Box, Text, useInput, usePaste, type Key } from 'ink';
import { useEffect, useRef, useState, type ReactNode } from 'react';

import type { InputHistory } from './input-history.js';
import { EMPTY_EDIT, applyEditKey, cleanInsert, editAtEnd, insertText, splitAtEnter, type EditState } from './line-editor.js';
import { KeyHints, keyRows } from './key-hints.js';
import { likeliest, type MenuItem, type NextStep } from './next-step.js';
import { MAX_INPUT_CHARS, type Suggestion } from './slash-commands.js';
import { FRAME_COLUMNS, MIN_ROW_WIDTH, onRows, textWidth } from './text-rows.js';
import { theme } from './theme.js';
import { CHOSEN, FieldText, NOT_CHOSEN, useColumns, useRows } from './widgets.js';

/** Props of [`InputBox`]. */
export interface InputBoxProps {
  onSubmit: (text: string) => void;
  suggestions: (value: string) => Suggestion[];
  history: InputHistory;
  /** Esc with nothing to close: stop the work in progress. */
  onEscape: () => void;
  /** Ctrl+C on an empty box. */
  onInterrupt: () => void;
  isActive: boolean;
  /** What stands in an empty box, or what makes it from the words for what Enter does now and the columns of a row. */
  placeholder?: string | ((does: string, width: number) => string);
  /** What to do next, while nothing else runs; shown below an empty box. */
  next?: NextStep | undefined;
  /** Enter on an empty box. */
  onNext?: () => void;
  /** What to do next is a menu to choose from, where there is one. */
  asMenu?: boolean;
  /** Enter on a line of the menu. */
  onChoose?: (item: MenuItem) => void;
  /** Whether something stands in the box, said when that changes. */
  onTyping?: (typing: boolean) => void;
  /** Text typed on another screen that belongs here, asked for once: it counts as typed now. */
  takeTyped?: () => string;
  /** Rows that the box and what stands below it can take without pushing what stands above them off the window. */
  room?: number;
}

/** What the box holds. */
interface BoxState {
  edit: EditState;
  /** The highlighted suggestion. */
  selected: number;
  /** The text whose suggestions were closed with Esc, or that came from the history. */
  dismissed: string | undefined;
  /** The line of the menu the arrows went to; the likeliest one until then. */
  chosen: MenuItem['id'] | undefined;
}

const EMPTY_BOX: BoxState = { edit: EMPTY_EDIT, selected: 0, dismissed: undefined, chosen: undefined };

/** The main input box. */
export function InputBox({
  onSubmit,
  suggestions,
  history,
  onEscape,
  onInterrupt,
  isActive,
  placeholder,
  next,
  onNext,
  asMenu = false,
  onChoose,
  onTyping,
  takeTyped,
  room = Number.POSITIVE_INFINITY,
}: InputBoxProps): ReactNode {
  const columns = useColumns();
  const [state, setState] = useState<BoxState>(EMPTY_BOX);
  // Several key presses can arrive before the next render, so each works on what the last one left.
  const current = useRef(state);
  current.current = state;

  const put = (change: Partial<BoxState>): void => {
    current.current = { ...current.current, ...change };
    // What stands above the box makes room before the menu opens below it, and takes it back when it is closed.
    const typing = current.current.edit.value.length > 0;
    if (typing) onTyping?.(true);
    setState(current.current);
    if (!typing) onTyping?.(false);
  };
  const edit = (next: EditState): void => put({ edit: next, selected: 0, dismissed: undefined });
  const open = (box: BoxState): Suggestion[] => (box.dismissed === box.edit.value ? [] : suggestions(box.edit.value));
  const highlighted = (box: BoxState): Suggestion | undefined => {
    const shown = open(box);
    return shown[Math.min(box.selected, shown.length - 1)];
  };
  const menu = asMenu ? next?.menu : undefined;
  /** The chosen line of the menu. */
  const choice = (box: BoxState): MenuItem | undefined =>
    menu === undefined || next === undefined ? undefined : (menu.find(({ id }) => id === box.chosen) ?? likeliest(menu, next.enter));

  const submit = (text: string): void => {
    put(EMPTY_BOX);
    history.reset();
    onSubmit(text);
  };
  const enter = (): void => {
    const { value } = current.current.edit;
    const suggestion = highlighted(current.current);
    if (suggestion && suggestion.value.trim() !== value.trim()) {
      if (suggestion.complete) submit(suggestion.value.trim());
      else edit(editAtEnd(suggestion.value));
    } else if (value.trim().length > 0) submit(value);
    else {
      const item = choice(current.current);
      if (item === undefined) {
        if (next !== undefined) onNext?.();
      } else if (item.command.endsWith(' ')) edit(editAtEnd(item.command));
      else onChoose?.(item);
    }
  };
  const type = (input: string, key: Partial<Key>): void => {
    splitAtEnter(input).forEach((text, i) => {
      if (i > 0) enter();
      const typed = applyEditKey(current.current.edit, text, key, { maxChars: MAX_INPUT_CHARS, multiline: false });
      if (typed) edit(typed);
    });
  };

  useEffect(() => {
    const typed = takeTyped?.() ?? '';
    if (typed !== '') type(typed, {});
    // Only when the box appears: what is typed from then on arrives here itself.
  }, []);
  const holdsText = state.edit.value.length > 0;
  useEffect(() => onTyping?.(holdsText), [holdsText]);

  useInput(
    (input, key) => {
      const { value } = current.current.edit;
      if (key.ctrl && input === 'c') {
        if (value.length > 0) {
          edit(EMPTY_EDIT);
          history.reset();
        } else onInterrupt();
        return;
      }
      if (key.return) {
        enter();
        return;
      }
      if (key.tab) {
        const suggestion = highlighted(current.current);
        if (suggestion) edit(editAtEnd(suggestion.value));
        return;
      }
      if (key.escape) {
        if (open(current.current).length > 0) put({ dismissed: value });
        else if (value.length > 0) edit(EMPTY_EDIT);
        else onEscape();
        return;
      }
      if (key.upArrow || key.downArrow) {
        const step = key.upArrow ? -1 : 1;
        const count = open(current.current).length;
        if (count > 0) {
          const from = Math.min(current.current.selected, count - 1);
          put({ selected: (from + step + count) % count });
          return;
        }
        const item = value === '' ? choice(current.current) : undefined;
        if (menu !== undefined && item !== undefined) {
          put({ chosen: menu[(menu.indexOf(item) + step + menu.length) % menu.length]?.id });
          return;
        }
        const entry = key.upArrow ? history.previous(value) : history.next();
        if (entry !== undefined) put({ edit: editAtEnd(entry), dismissed: entry });
        return;
      }
      type(input, key);
    },
    { isActive },
  );
  usePaste((text) => edit(insertText(current.current.edit, cleanInsert(text, true), MAX_INPUT_CHARS)), { isActive });

  const chosen = choice(state);
  const width = columns - FRAME_COLUMNS - 2;
  const words = typeof placeholder === 'function' ? placeholder(chosen?.does ?? next?.enter.does ?? '', width) : placeholder;
  const below = room - BOX_ROWS;
  return (
    <Box flexDirection="column">
      <Box borderStyle="round" borderColor={theme.muted} paddingX={1}>
        <Box flexShrink={0}>
          <Text color={theme.accent}>{'> '}</Text>
        </Box>
        <FieldText
          state={state.edit}
          {...(words !== undefined ? { placeholder: onRows(words, width) } : {})}
          showCursor={isActive}
        />
      </Box>
      <SuggestionMenu items={open(state)} selected={state.selected} columns={columns} room={below} />
      {holdsText ? null : menu !== undefined && chosen !== undefined ? (
        <Menu items={menu} chosen={chosen} columns={columns} room={below} />
      ) : next !== undefined ? (
        <NextSteps next={next} columns={columns} />
      ) : null}
    </Box>
  );
}

/** Fewest rows of a window with room for empty rows around the menu. */
export const AIRY_ROWS = 30;
/** Fewest rows with room for one below it. */
const LOOSE_ROWS = 20;
/** Rows of the box with one row of text in it. */
const BOX_ROWS = 3;
/** Most rows that the box and the menu below it take where every line of the menu stands on one row, without the empty ones. */
export const MENU_AREA = 8;

/** How many rows of `width` columns the texts take, one below the other. */
function rowsOf(texts: readonly string[], width: number): number {
  return onRows(texts.join('\n'), width).split('\n').length;
}

/** Between the labels of the menu and what stands beside them. */
const LABEL_GAP = 4;
/** The keys of the menu. */
const MENU_KEYS = [
  { key: 'Enter', does: 'choose' },
  { key: '↑↓', does: 'move' },
  { key: '/', does: 'all commands' },
];

/** What to do next as a menu: a line for each, what is chosen marked, and the keys. Empty rows stand around it only where `room` has them left. */
function Menu({ items, chosen, columns, room }: { items: readonly MenuItem[]; chosen: MenuItem; columns: number; room: number }): ReactNode {
  const rows = useRows();
  const wide = Math.max(...items.map(({ label }) => textWidth(label))) + LABEL_GAP;
  const beside = columns - 4 - CHOSEN.length - wide >= MIN_HINT_COLUMNS;
  const width = columns - 4 - CHOSEN.length - (beside ? wide : 0);
  const keys = keyRows(MENU_KEYS, columns - 4);
  const spare = room - keys.length - (beside ? 0 : items.length) - rowsOf(items.map(({ about }) => about), width);
  const air = rows >= AIRY_ROWS && spare >= 3 ? 1 : 0;
  return (
    <Box flexDirection="column" paddingX={2} marginTop={air} marginBottom={rows >= LOOSE_ROWS && spare >= 1 ? 1 : 0}>
      {items.map((item) => {
        const { id, label, about } = item;
        const isChosen = item === chosen;
        return (
          <Box key={id} flexDirection={beside ? 'row' : 'column'}>
            <Box flexShrink={0}>
              <Text color={isChosen ? theme.accent : undefined} bold={isChosen}>
                {`${isChosen ? CHOSEN : NOT_CHOSEN}${beside ? label.padEnd(wide) : label}`}
              </Text>
            </Box>
            <Box marginLeft={beside ? 0 : CHOSEN.length}>
              <Text dimColor={!isChosen}>{onRows(about, width)}</Text>
            </Box>
          </Box>
        );
      })}
      <Box flexDirection="column" marginTop={air}>
        <KeyHints rows={keys} />
      </Box>
    </Box>
  );
}

/** What to do next, below an empty box: what Enter does, and the commands for the rest. */
function NextSteps({ next, columns }: { next: NextStep; columns: number }): ReactNode {
  const rows = [{ key: 'Enter', does: next.enter.does }, ...next.others.map(({ command, does }) => ({ key: command, does }))];
  const wide = Math.max(...rows.map(({ key }) => key.length)) + 2;
  return (
    <Box flexDirection="column" paddingX={1}>
      {rows.map(({ key, does }, i) => (
        <Box key={key}>
          <Box flexShrink={0} width={wide + 1}>
            {i === 0 ? <Text {...theme.keyHint}>{` ${key} `}</Text> : <Text bold>{` ${key}`}</Text>}
          </Box>
          <Text dimColor>{onRows(does, columns - 4 - wide)}</Text>
        </Box>
      ))}
    </Box>
  );
}

/** Suggestions on screen at a time, at most and at least. */
const MENU_ROWS = 8;
const MIN_MENU_ROWS = 3;
/** Fewest columns worth using for a description. */
const MIN_HINT_COLUMNS = 20;

/**
 * The suggestions around the highlighted one, whose description shows in full, with what the command
 * takes below it; the others show one row each. When there are more than fit into `room`, a last row
 * says where in the list this is.
 */
function SuggestionMenu({ items, selected, columns, room }: { items: readonly Suggestion[]; selected: number; columns: number; room: number }): ReactNode {
  if (items.length === 0) return null;
  // Two columns of padding on each side, two for the marker and two between label and description.
  const labels = Math.max(...items.map((item) => textWidth(item.label))) + 2;
  const beside = columns - 6 - labels >= MIN_HINT_COLUMNS;
  const width = Math.max(MIN_ROW_WIDTH, columns - 4 - (beside ? labels + 2 : 4));
  const index = Math.min(selected, items.length - 1);
  // Those that are highlighted next have to fit as well, with the last row, so that the list scrolls evenly. There can be thousands in all.
  const near = items.slice(Math.max(0, index - MENU_ROWS), index + MENU_ROWS);
  const tallest = Math.max(...near.map(({ hint, usage }) => rowsOf(usage === undefined ? [hint] : [hint, usage], width))) + (beside ? 0 : 1);
  const most = Math.max(MIN_MENU_ROWS, Math.min(MENU_ROWS, room - tallest));
  const start = Math.max(0, Math.min(index - Math.floor(most / 2), items.length - most));
  const shown = items.slice(start, start + most);
  return (
    <Box flexDirection="column" paddingX={2}>
      {shown.map((item, i) => {
        const isSelected = start + i === index;
        return (
          <Box key={item.value + item.label} flexDirection={beside ? 'row' : 'column'}>
            <Box {...(beside ? { width: labels + 2 } : {})} flexShrink={0}>
              <Text color={isSelected ? theme.accent : undefined} bold={isSelected}>
                {`${isSelected ? CHOSEN : NOT_CHOSEN}${item.label}`}
              </Text>
            </Box>
            {beside || isSelected ? (
              <Box marginLeft={beside ? 0 : 4} width={width} flexDirection="column">
                {isSelected ? <Text>{onRows(item.hint, width)}</Text> : <Text wrap="truncate-end">{item.hint}</Text>}
                {isSelected && item.usage !== undefined ? <Text dimColor>{item.usage}</Text> : null}
              </Box>
            ) : null}
          </Box>
        );
      })}
      {items.length > shown.length ? <Text dimColor>{`  ${index + 1} of ${items.length} · ↑↓ for more`}</Text> : null}
    </Box>
  );
}

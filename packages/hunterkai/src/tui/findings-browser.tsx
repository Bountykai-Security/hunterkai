/**
 * The findings of a scan: a list with the most important ones first, and the page of one finding.
 *
 * Nothing is cut: a finding, a line of the page and the lines around them take as many rows as they
 * need, and scrolling counts rows. The keys stand on the screen. Others work as well: j/k for the
 * arrows, Home/End or g/G for the first and the last finding, → or l to open, ← or q to go back, and
 * the space bar for the next page of a finding.
 *
 * @module
 */

import { Text, useInput, type Key } from 'ink';
import { Fragment, useMemo, useRef, useState, type ReactNode } from 'react';

import type { AppFeatures } from '../features.js';
import type { Finding } from '../types.js';
import type { HandoverRequest, ResultsPlace, ResultsView } from './app-controller.js';
import { detailRows, type DetailLine, type DetailRow } from './detail-rows.js';
import { DetailText } from './detail-text.js';
import { BADGE_COLUMNS, listLayout, listRows, listedFinding, matching, type ListedFinding } from './finding-list.js';
import { findingPage } from './finding-page.js';
import { FindingRow, MARK_COLUMNS } from './finding-row.js';
import { findingDetail, severitiesOf } from './finding-view.js';
import { canHandOver, certaintyOf, countOf, findingSections, givingWords, isListedFirst, listCaveat, listHeading, listSummary, offerWords } from './finding-words.js';
import { KeyHints, keyRows, type KeyHint } from './key-hints.js';
import { EMPTY_EDIT, applyEditKey, editAtEnd, isEnter, splitAtEnter, type EditState } from './line-editor.js';
import { AIRY_ROWS, HeadingLines, MARGIN_ROWS, ReadingScreen, Rule, headRows, headingRows, whereItFits, type HeadRow } from './reading-screen.js';
import { displayLine } from './sanitize.js';
import { SeverityBadge, SeverityBars } from './severity.js';
import { FRAME_COLUMNS, MIN_ROW_WIDTH, readingRows } from './text-rows.js';
import { Remark } from './transcript.js';
import { FieldText, NOT_CHOSEN } from './widgets.js';

/** What the results can ask the app to do. */
export interface ResultActions {
  close: () => void;
  /** Scan the same folder again. */
  scanAgain: () => void;
  /** A slash command typed over the results: the slash and what came with it. */
  command: (text: string) => void;
  /** Give findings to a coding agent, or write them to a file for one. */
  handOver: (request: HandoverRequest) => void;
  /** Close a finding (by occurrence id) that is harmless. `after`: where the results go on then. */
  dismiss: (id: string, place: ResultsPlace, after: ResultsPlace) => void;
  /** Take the dismissal of a finding back. */
  openAgain: (id: string, place: ResultsPlace) => void;
  /** Show what became of the findings of the scan before. */
  showChanges: (place: ResultsPlace | undefined) => void;
}

/** Props of [`FindingsBrowser`]. */
export interface FindingsBrowserProps {
  results: ResultsView;
  /** Columns of the terminal, and rows available for the browser. */
  columns: number;
  height: number;
  /** What this version offers: the engine details name `/fix` only where it exists. */
  features: AppFeatures;
  actions: ResultActions;
  isActive?: boolean;
}

type Row = { kind: 'header'; text: string } | { kind: 'finding'; finding: Finding; index: number };

function clamp(value: number, low: number, high: number): number {
  return Math.min(Math.max(value, low), Math.max(low, high));
}

/** A part of the list, from the item `start` to the one before `end`. */
interface Part {
  readonly start: number;
  readonly end: number;
}

/**
 * The items around `focus` that fit `height`, whole ones only, as evenly before it as after it. A heading
 * whose first finding has no room stays away as well: it would seem to belong to what stands below the list.
 */
function windowAround(heights: readonly number[], focus: number, height: number, isHeading: (item: number) => boolean): Part {
  let start = focus;
  let end = focus + 1;
  let used = heights[focus] ?? 0;
  for (let grew = true; grew; ) {
    grew = false;
    const before = heights[start - 1];
    if (before !== undefined && used + before <= height) {
      start -= 1;
      used += before;
      grew = true;
    }
    const after = heights[end];
    if (after !== undefined && used + after <= height) {
      end += 1;
      used += after;
      grew = true;
    }
  }
  return { start, end: end - 1 > focus && isHeading(end - 1) ? end - 1 : end };
}

/**
 * The finding a page key goes to from finding `cursor`: as far on as the screen around it still
 * joins the one on display, so that no finding between them is passed over unseen. `places` holds
 * the item of each finding, `screenOf` says which items are on screen around a finding, and `step` is
 * 1 for the next page, -1 for the previous.
 */
function pageFrom(screenOf: (finding: number) => Part, places: readonly number[], cursor: number, step: 1 | -1): number {
  const now = screenOf(cursor);
  const exists = (finding: number): boolean => finding >= 0 && finding < places.length;
  const onScreen = (finding: number): boolean => (places[finding] ?? 0) >= now.start && (places[finding] ?? 0) < now.end;
  const joins = (finding: number): boolean => (step === 1 ? screenOf(finding).start <= now.end : screenOf(finding).end >= now.start);
  let next = cursor;
  while (exists(next) && onScreen(next)) next += step;
  if (!exists(next)) return step === 1 ? places.length - 1 : 0;
  while (exists(next + step) && joins(next + step)) next += step;
  return next;
}

/** Text the browser itself writes, on the rows it was split into. */
function Lines({ rows, bold = false }: { rows: readonly string[]; bold?: boolean }): ReactNode {
  return rows.map((text, i) => (
    <Text key={i} bold={bold}>
      {text}
    </Text>
  ));
}

/** The heading of a list that was searched for `words`. */
function foundWords(found: number, findings: number, words: string): string {
  if (found === 0) return `${findings === 1 ? 'The finding does not have' : `None of the ${findings} findings has`} "${words}".`;
  return `${found} of ${countOf(findings, 'finding')} ${found === 1 ? 'has' : 'have'} "${words}".`;
}

/** Columns before the title at the top of a page: the badge and the space after it. */
const TITLE_AT = BADGE_COLUMNS + 2;
/** Fewest columns for a title beside the badge. */
const MIN_TITLE_COLUMNS = 24;

/** The top of the page of one finding. */
interface PageHead {
  /** The title, and at the right edge its place in the list and its id. The first row has the badge before it. */
  readonly rows: readonly HeadRow[];
  /** Rows of the title that go below the badge, because there is no room beside it. */
  readonly below: readonly string[];
}

function pageHeadOf({ title, id }: ListedFinding, position: string, width: number): PageHead {
  const aside = `${position} · ${id}`;
  const room = width - TITLE_AT;
  return room - aside.length - 2 >= MIN_TITLE_COLUMNS ? { rows: headRows(title, aside, room), below: [] } : { rows: headRows('', aside, room), below: readingRows(title, width) };
}

function PageTop({ finding, head }: { finding: ListedFinding; head: PageHead }): ReactNode {
  return (
    <>
      {head.rows.map(({ words, aside, gap }, i) => (
        <Text key={i} wrap="truncate-end">
          {i === 0 ? <SeverityBadge severity={finding.severity} /> : ' '.repeat(BADGE_COLUMNS)}
          {' '.repeat(TITLE_AT - BADGE_COLUMNS)}
          <Text bold>{words}</Text>
          {' '.repeat(gap)}
          <Text dimColor>{aside}</Text>
        </Text>
      ))}
      <Lines rows={head.below} bold />
    </>
  );
}

/** What `d` does with a finding. */
function dismissKey(finding: Finding | undefined): KeyHint {
  return { key: 'd', does: finding?.disposition === 'human_dismissed' ? 'open again' : 'dismiss' };
}

const CHANGES_KEY: KeyHint = { key: 'c', does: 'what changed' };

/** The keys that give findings away; none where there is nothing to give. */
function handoverKeys(does: string | undefined): KeyHint[] {
  return does === undefined
    ? []
    : [
        { key: 'a', does },
        { key: 'w', does: 'save as a file' },
      ];
}

/**
 * The keys of the list, the most useful first. `giving`: what giving findings away is called, when there
 * are any to give. `compared`: there is a page about what changed.
 */
function listKeys(selected: Finding | undefined, giving: string | undefined, filtered: boolean, compared: boolean): KeyHint[] {
  if (selected === undefined) {
    return [
      { key: 'f', does: 'find something else' },
      { key: 's', does: 'scan again' },
      { key: 'Esc', does: 'show all' },
    ];
  }
  return [
    { key: 'Enter', does: 'read it' },
    ...handoverKeys(giving),
    dismissKey(selected),
    { key: 's', does: 'scan again' },
    ...(compared ? [CHANGES_KEY] : []),
    { key: 'f', does: 'find' },
    { key: '↑↓ PgUp PgDn', does: 'move' },
    { key: 'Esc', does: filtered ? 'show all' : 'close' },
  ];
}

/** The keys of a finding's page; `details` says whether the engine's record is on screen. */
function pageKeys(selected: Finding | undefined, details: boolean): KeyHint[] {
  return [
    ...handoverKeys(selected !== undefined && canHandOver(selected) ? 'give it to your coding agent' : undefined),
    dismissKey(selected),
    { key: 's', does: 'scan again' },
    { key: '↑↓', does: 'scroll' },
    { key: 'n', does: 'next' },
    { key: 'p', does: 'previous' },
    { key: 'e', does: details ? 'plain words' : 'engine details' },
    { key: 'Esc', does: 'back to the list' },
  ];
}

/** Fewest rows for the findings themselves. */
const MIN_LIST_ROWS = 4;
/** Longest text to find. */
const MAX_FIND_CHARS = 200;

/** Rows of findings that stay on screen before the bars take any. */
const ROWS_BEFORE_BARS = 12;

/** The rows around the findings. What is not needed for reading them goes first when the window is low. */
interface Surround {
  readonly head: readonly HeadRow[];
  /** Rows of the bars and the empty ones around them. */
  readonly bars: number;
  readonly caveat: readonly string[];
  readonly remarks: readonly string[];
  /** The line above the findings, with the place in the list. Without it the place stands in the head. */
  readonly rule: number;
  /** Rows kept for what the word beside the selected finding means. */
  readonly meaning: number;
  readonly keys: ReadonlyArray<readonly KeyHint[]>;
  /** Empty rows below the findings, and above and below the screen. */
  readonly gap: number;
  readonly margin: number;
}

function surroundHeight(parts: Surround): number {
  return parts.head.length + parts.bars + parts.caveat.length + parts.remarks.length + parts.rule + parts.meaning + parts.keys.length + parts.gap + 2 * parts.margin;
}

/** As many remarks as `rows` hold, and how many more there are. */
function remarkRows(remarks: readonly string[], width: number, rows: number): string[] {
  const all = remarks.map((remark) => readingRows(`Note: ${remark}`, width));
  const shown: string[] = [];
  for (const [i, remark] of all.entries()) {
    const rest = all.length - i;
    if (shown.length + remark.length + (rest > 1 ? 1 : 0) > rows) {
      return [...shown, ...readingRows(`Note: ${rest === 1 ? 'there is a remark' : `there are ${rest} remarks`} about this scan above the list; Esc closes it.`, width).slice(0, 2)];
    }
    shown.push(...remark);
  }
  return shown;
}

/** The browser. */
export function FindingsBrowser({ results, columns, height, features, actions, isActive = true }: FindingsBrowserProps): ReactNode {
  const { findings, total, notes, about, compared, place } = results;
  const width = Math.max(MIN_ROW_WIDTH, columns - FRAME_COLUMNS);
  const [left] = useState(() => (place === undefined ? -1 : inOrder(findings, place.find).findIndex((f) => f.occurrence_id === place.finding)));
  const [cursor, setCursor] = useState(Math.max(0, left));
  const [page, setPage] = useState(place?.page === true && left >= 0);
  const [details, setDetails] = useState(false);
  const [scroll, setScroll] = useState(0);
  const [find, setFind] = useState<EditState>(() => editAtEnd(place?.find ?? ''));
  const [finding, setFinding] = useState(false);
  // Several key presses can arrive before the next render, so each works on what the last one left.
  const findNow = useRef(find);
  findNow.current = find;
  /** A command goes on in the input box, and so does what is typed before that is on screen. */
  const leaving = useRef(false);

  const { rows, ordered } = useMemo(() => {
    const built: Row[] = [];
    const flat: Finding[] = [];
    for (const section of findingSections(matching(findings, find.value))) {
      if (section.title !== undefined) built.push({ kind: 'header', text: section.title });
      for (const item of section.findings) {
        built.push({ kind: 'finding', finding: item, index: flat.length });
        flat.push(item);
      }
    }
    return { rows: built, ordered: flat };
  }, [findings, find.value]);
  const count = ordered.length;
  const at = clamp(cursor, 0, count - 1);
  const selected = ordered[at];
  const position = `${count === 0 ? 0 : at + 1} of ${count}`;

  // The page of one finding.
  const top = selected === undefined ? undefined : listedFinding(selected);
  const wholeHead = top === undefined ? undefined : pageHeadOf(top, position, width);
  // A title that takes many rows scrolls with the text.
  const headIsLong = wholeHead !== undefined && wholeHead.rows.length + wholeHead.below.length > Math.max(2, Math.floor(height / 5));
  const pageHead = headIsLong && top !== undefined ? pageHeadOf({ ...top, title: '' }, position, width) : wholeHead;
  const airy = height >= AIRY_ROWS;
  const pageRows: DetailRow[] = useMemo(() => {
    if (selected === undefined || !page) return [];
    const lines: DetailLine[] = details ? findingDetail(selected, features) : findingPage(selected, notes.get(selected.fix_note));
    return detailRows(headIsLong ? lines : lines.filter(({ tone }) => tone !== 'title'), width, airy);
  }, [selected, page, details, features, notes, width, headIsLong, airy]);
  const pageHints = keyRows(pageKeys(selected, details), width, height >= 14 ? 3 : 1);
  const pageMargin = height >= MARGIN_ROWS ? 1 : 0;
  // The place in the text takes one row.
  const pageHeight = Math.max(3, height - 1 - 2 * pageMargin - (pageHead === undefined ? 0 : pageHead.rows.length + pageHead.below.length) - pageHints.length);
  const maxScroll = Math.max(0, pageRows.length - pageHeight);

  // The list.
  const { layout, listed, heights, places, meaningRows } = useMemo(() => {
    const said = ordered.map(listedFinding);
    const placed = listLayout(said, width - MARK_COLUMNS);
    return {
      layout: placed,
      listed: said,
      heights: rows.map((row) => (row.kind === 'header' ? headingRows(row.text, '', width).length : listRows(said[row.index] ?? listedFinding(row.finding), placed).length)),
      places: rows.flatMap((row, i) => (row.kind === 'finding' ? [i] : [])),
      // The row about the selected finding keeps its height, so that the list does not jump.
      meaningRows: Math.max(0, ...[...new Set(ordered.map(meaningLine))].map((text) => readingRows(text, width).length)),
    };
  }, [rows, ordered, width]);
  const filtered = find.value.trim() !== '';
  // What the list gives away: the findings it was searched for, or the ones to read first.
  const found = ordered.filter(canHandOver).length;
  const giving = !filtered ? offerWords(ordered) : found === 0 ? undefined : givingWords(found, count);
  const findKeys: readonly KeyHint[] = [...(count === 0 ? [] : [{ key: 'Enter', does: 'keep these' }, { key: '↑↓', does: 'move' }]), { key: 'Esc', does: 'show all' }];
  const keysIn = (maxRows?: number): KeyHint[][] => keyRows(finding ? findKeys : listKeys(selected, giving, filtered, compared), width, maxRows);
  const words = filtered ? foundWords(count, findings.length, displayLine(find.value.trim(), 60)) : listSummary(findings, total);
  const measured = filtered ? '' : (about.measured ?? '');
  const severities = filtered || finding ? [] : severitiesOf(findings.filter(isListedFirst));
  const room = height - (finding || filtered ? 1 : 0);
  // A finding is never cut, so the list has at least the rows of the tallest one. What can be done stays on
  // screen longer than a second finding, and than what the word beside a finding means: its page says that too.
  const tallest = Math.max(...heights, 1);
  const few = Math.max(MIN_LIST_ROWS, tallest);
  const all = heights.reduce((sum, rowsOfOne) => sum + rowsOfOne, 0);
  const headed = (heading: string): readonly HeadRow[] => headingRows(heading, whereItFits(measured, heading, width), width);
  const withoutBars = { head: headed(words), bars: 0 };
  let parts: Surround = {
    ...(severities.length === 0 ? withoutBars : { head: headed(listHeading(findings, total, about.folder)), bars: severities.length + 2 }),
    caveat: readingRows(count === 0 ? 'What can be found: words of a title, a path, a severity or an id, for example "sql critical".' : `${listCaveat(findings)} ${about.reading}`, width),
    remarks: remarkRows(about.remarks, width, Math.max(2, Math.floor(height / 6))),
    rule: count === 0 ? 0 : 1,
    meaning: meaningRows,
    keys: keysIn(),
    gap: 1,
    margin: 1,
  };
  for (const [wanted, change] of [
    [Math.min(all, ROWS_BEFORE_BARS), withoutBars],
    [few * 2, { gap: 0 }],
    [few * 2, { margin: 0 }],
    [few * 2, { rule: 0, head: headingRows(words, position, width) }],
    [few, { meaning: 0 }],
    [tallest, { keys: keysIn(1) }],
    [tallest, { caveat: [] }],
    [tallest, { remarks: [] }],
  ] as const) {
    if (room - surroundHeight(parts) < wanted) parts = { ...parts, ...change };
  }
  const listHeight = Math.max(3, room - surroundHeight(parts));
  // Where the whole list fits, an empty row stands above each heading in it.
  const headings = rows.filter((row, i) => row.kind === 'header' && i > 0).length;
  const loose = all + headings <= listHeight;
  const screenOf = (index: number): Part => windowAround(heights, places[index] ?? 0, listHeight, (i) => rows[i]?.kind === 'header');

  const move = (input: string, key: Key): boolean => {
    if (key.downArrow || input === 'j') setCursor((c) => clamp(Math.min(c, count - 1) + 1, 0, count - 1));
    else if (key.upArrow || input === 'k') setCursor((c) => clamp(Math.min(c, count - 1) - 1, 0, count - 1));
    else if (key.pageDown) setCursor((c) => pageFrom(screenOf, places, clamp(c, 0, count - 1), 1));
    else if (key.pageUp) setCursor((c) => pageFrom(screenOf, places, clamp(c, 0, count - 1), -1));
    else if (key.home || input === 'g') setCursor(0);
    else if (key.end || input === 'G') setCursor(count - 1);
    else return false;
    return true;
  };
  const showAll = (): void => {
    // The finding that was selected stays selected.
    const kept = selected;
    setFind(EMPTY_EDIT);
    setFinding(false);
    setCursor(kept === undefined ? 0 : Math.max(0, inOrder(findings, '').indexOf(kept)));
  };
  /** What a key asks for on both screens: the finding on display, the ones the list was searched for, or the ones to read first. */
  const act = (input: string): boolean => {
    if (input === 's') {
      actions.scanAgain();
      return true;
    }
    if (selected === undefined) return false;
    const id = selected.occurrence_id;
    const here: ResultsPlace = { finding: id, page, find: find.value };
    if (input === 'd') {
      // A closed finding moves to the end of the list, so the next one takes its place.
      const next = ordered[at + 1] ?? ordered[at - 1] ?? selected;
      if (selected.disposition === 'human_dismissed') actions.openAgain(id, here);
      else actions.dismiss(id, here, { finding: next.occurrence_id, page: false, find: find.value });
    } else if (input === 'a' || input === 'w') {
      // The key is not on the screen of a closed finding, or of a list that has only those.
      if (page ? !canHandOver(selected) : giving === undefined) return true;
      const only = page ? [selected] : filtered ? ordered : undefined;
      actions.handOver({
        place: here,
        ...(only === undefined ? {} : { ids: only.map((f) => f.occurrence_id) }),
        ...(input === 'w' ? { target: 'file' as const } : {}),
      });
    } else return false;
    return true;
  };

  useInput(
    (input, key) => {
      if (leaving.current) {
        actions.command(key.return ? '\r' : input);
        return;
      }
      if (finding) {
        if (key.escape) showAll();
        else if (key.return) setFinding(false);
        else if (key.upArrow || key.downArrow || key.pageUp || key.pageDown) move('', key);
        else {
          const [text = '', ...rest] = splitAtEnter(input);
          const next = applyEditKey(findNow.current, text, key, { maxChars: MAX_FIND_CHARS, multiline: false });
          if (next) {
            findNow.current = next;
            setFind(next);
            setCursor(0);
          }
          if (rest.length > 0) setFinding(false);
        }
        return;
      }
      // Ctrl+C belongs to the app, and no other such combination is a key of the results. (Esc counts as "meta".)
      if (key.ctrl || (key.meta && !key.escape)) return;
      // Something typed that begins with a slash is a command, wherever a finding is read.
      if (input.startsWith('/')) {
        leaving.current = true;
        actions.command(input);
        return;
      }
      if (page) {
        if (key.escape || input === 'q' || key.leftArrow || input === 'h') {
          setPage(false);
          return;
        }
        if (key.downArrow || input === 'j') setScroll((s) => clamp(s + 1, 0, maxScroll));
        else if (key.upArrow || input === 'k') setScroll((s) => clamp(s - 1, 0, maxScroll));
        else if (key.pageDown || input === ' ') setScroll((s) => clamp(s + pageHeight, 0, maxScroll));
        else if (key.pageUp) setScroll((s) => clamp(s - pageHeight, 0, maxScroll));
        else if (input === 'n' || input === 'p') {
          setCursor(clamp(at + (input === 'n' ? 1 : -1), 0, count - 1));
          setScroll(0);
        } else if (input === 'e') {
          setDetails((shown) => !shown);
          setScroll(0);
        } else act(input);
        return;
      }
      if (key.escape && filtered) {
        showAll();
        return;
      }
      if (key.escape || input === 'q' || key.leftArrow) {
        actions.close();
        return;
      }
      if (input === 'c' && compared) {
        actions.showChanges(selected === undefined ? undefined : { finding: selected.occurrence_id, page: false, find: find.value });
        return;
      }
      if (act(input) || findings.length === 0) return;
      if (input === 'f') setFinding(true);
      else if (count === 0 || move(input, key)) return;
      else if (isEnter(input, key) || key.rightArrow || input === 'l') {
        setScroll(0);
        setPage(true);
      }
    },
    { isActive },
  );

  if (findings.length === 0) {
    const reading = about.nothingChecked ? about.reading.replace(/^Nothing was checked: (.)/, (_, first: string) => first.toUpperCase()) : `That does not mean the code is secure. ${about.reading}`;
    return (
      <ReadingScreen margin={1}>
        <HeadingLines rows={headingRows(about.nothingChecked ? 'Nothing was checked.' : 'This scan has no findings.', about.measured ?? '', width)} />
        <Text> </Text>
        <Lines rows={readingRows(reading, width)} />
        {about.remarks.map((remark, i) => (
          <Remark key={i} text={remark} width={width} />
        ))}
        <Text> </Text>
        <KeyHints
          rows={keyRows(
            [
              { key: 's', does: 'scan again' },
              ...(compared ? [CHANGES_KEY] : []),
              { key: '/', does: about.nothingChecked ? 'type a command, for example /scan <another folder>' : 'type a command, for example /coverage' },
              { key: 'Esc', does: 'close' },
            ],
            width,
          )}
        />
      </ReadingScreen>
    );
  }

  if (page && top !== undefined && pageHead !== undefined) {
    const from = clamp(scroll, 0, maxScroll);
    const last = Math.min(from + pageHeight, pageRows.length);
    return (
      <ReadingScreen margin={pageMargin}>
        <PageTop finding={top} head={pageHead} />
        <DetailText rows={pageRows.slice(from, last)} />
        <Text dimColor>{last < pageRows.length ? `↓ more: rows ${from + 1}-${last} of ${pageRows.length}` : from > 0 ? `the end: rows ${from + 1}-${last} of ${pageRows.length}` : ' '}</Text>
        <KeyHints rows={pageHints} />
      </ReadingScreen>
    );
  }

  const { start, end } = screenOf(at);
  const last = rows[end - 1];
  const below = last?.kind === 'finding' ? count - 1 - last.index : 0;
  // A list that scrolls keeps its height, so that nothing below it moves.
  const spare = all > listHeight ? Math.max(0, listHeight - heights.slice(start, end).reduce((sum, taken) => sum + taken, 0)) : 0;
  const meaning = selected === undefined ? [] : readingRows(meaningLine(selected), width);
  return (
    <ReadingScreen margin={parts.margin}>
      <HeadingLines rows={parts.head} />
      {parts.bars > 0 ? (
        <>
          <Text> </Text>
          <SeverityBars counts={severities} width={width} />
          <Text> </Text>
        </>
      ) : null}
      <Lines rows={parts.caveat} />
      <Lines rows={parts.remarks} />
      {parts.rule > 0 ? <Rule width={width} words={position} /> : null}
      {rows.slice(start, end).map((row, i) => {
        if (row.kind === 'header') {
          return (
            <Fragment key={`h${start + i}`}>
              {loose && start + i > 0 ? <Text> </Text> : null}
              <HeadingLines rows={headingRows(row.text, '', width)} />
            </Fragment>
          );
        }
        const said = listed[row.index];
        return said === undefined
          ? null
          : listRows(said, layout).map((cells, r) => <FindingRow key={`f${row.index}-${r}`} row={cells} severity={said.severity} chosen={row.index === at} />);
      })}
      {Array.from({ length: spare + parts.gap }, (_, i) => (
        <Text key={`b${i}`} dimColor>
          {i === 0 && below > 0 ? `${NOT_CHOSEN}↓ ${below} more` : ' '}
        </Text>
      ))}
      {parts.meaning > 0 ? <Lines rows={[...Array.from({ length: Math.max(0, parts.meaning - meaning.length) }, () => ' '), ...meaning]} /> : null}
      {finding || filtered ? (
        <Text wrap="truncate-start">
          <Text bold>Find: </Text>
          <FieldText state={find} placeholder="words of a title, a path, a severity or an id" showCursor={finding} />
        </Text>
      ) : null}
      <KeyHints rows={parts.keys} />
    </ReadingScreen>
  );
}

/** The findings that have the words of `find`, in the order of the list. */
function inOrder(findings: readonly Finding[], find: string): Finding[] {
  return findingSections(matching(findings, find)).flatMap((section) => section.findings);
}

/** What the word beside a finding means, for the selected one. */
function meaningLine(finding: Finding): string {
  const { word, meaning } = certaintyOf(finding);
  return `${word}: ${meaning}`;
}

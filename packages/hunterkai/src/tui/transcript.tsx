/**
 * The transcript: finished items, each rendered once into the terminal's scrollback (Ink's
 * `Static`), and the live area below it for work in progress.
 *
 * Every string reaching these components is escaped by the controller already.
 *
 * @module
 */

import { Box, Static, Text, useIsScreenReaderEnabled } from 'ink';
import type { ReactNode } from 'react';

import type { BusyKind, EntryTone, LiveView, TranscriptEntry } from './app-controller.js';
import { DiffView, diffStats } from './diff-view.js';
import { FindingRows } from './finding-row.js';
import { Heading, Start } from './logo.js';
import { HeadingLines, headingRows, whereItFits } from './reading-screen.js';
import { RunningScanView } from './running-scan.js';
import { SeverityBars } from './severity.js';
import { onRows, textWidth } from './text-rows.js';
import { theme } from './theme.js';

function toneColor(tone: EntryTone): string | undefined {
  switch (tone) {
    case 'success':
      return theme.success;
    case 'warning':
      return theme.warning;
    case 'error':
      return theme.error;
    case 'muted':
      return theme.muted;
    case 'info':
      return undefined;
  }
}

/** Columns of the commands in the help. */
const COMMAND_COLUMNS = 24;

/** A command and what it does: side by side where both fit, or one below the other. */
function HelpRow({ command, summary, columns }: { command: string; summary: string; columns: number }): ReactNode {
  const beside = columns >= 2 * COMMAND_COLUMNS && textWidth(command) < COMMAND_COLUMNS;
  const indent = columns >= 2 * COMMAND_COLUMNS ? COMMAND_COLUMNS : 2;
  return (
    <Box paddingLeft={2} flexDirection={beside ? 'row' : 'column'}>
      <Box {...(beside ? { width: COMMAND_COLUMNS } : {})} flexShrink={0}>
        <Text color={theme.accent}>{command}</Text>
      </Box>
      <Box marginLeft={beside ? 0 : indent} width={columns - (beside ? COMMAND_COLUMNS : indent)}>
        <Text>{onRows(summary, columns - (beside ? COMMAND_COLUMNS : indent))}</Text>
      </Box>
    </Box>
  );
}

/** What a finished scan says about the findings it does not list, after the ones it does. */
function moreFindings(more: number, listed: number): string {
  if (listed > 0) return `and ${more} more: /findings lists them all.`;
  return more === 1 ? '/findings shows it.' : '/findings lists them.';
}

const REMARK = 'Note: ';

/** Something to know about a scan. The word says that it matters, also on a terminal without colours. */
export function Remark({ text, width }: { text: string; width: number }): ReactNode {
  return (
    <Text>
      <Text bold>{REMARK}</Text>
      {onRows(REMARK + text, width).slice(REMARK.length)}
    </Text>
  );
}

/** A mark and the text that stands beside it. */
function Marked({ mark, colour, text, width, bold = false }: { mark: string; colour: string | undefined; text: string; width: number; bold?: boolean }): ReactNode {
  return (
    <Box>
      <Box flexShrink={0}>
        <Text color={colour}>{mark}</Text>
      </Box>
      <Text bold={bold}>{onRows(text, width - textWidth(mark))}</Text>
    </Box>
  );
}

/** One finished transcript item. */
export function EntryView({ entry, columns }: { entry: TranscriptEntry; columns: number }): ReactNode {
  switch (entry.kind) {
    case 'banner':
      return <Start version={entry.version} folder={entry.folder} columns={columns} />;
    case 'user':
      return (
        <Box marginTop={1}>
          <Marked mark="> " colour={theme.muted} text={entry.text} width={columns} bold />
        </Box>
      );
    case 'assistant':
      return (
        <Box marginTop={1}>
          <Marked mark="● " colour={theme.accent} text={entry.text} width={columns} />
        </Box>
      );
    case 'line':
      return (
        <Box paddingLeft={2}>
          <Text color={toneColor(entry.tone)}>{onRows(entry.text, columns - 2)}</Text>
        </Box>
      );
    case 'block':
      return (
        <Box flexDirection="column" marginTop={1} paddingLeft={2}>
          <Heading width={columns - 2}>{entry.title}</Heading>
          <Text>{onRows(entry.text, columns - 2)}</Text>
        </Box>
      );
    case 'scan': {
      // It stands between the edges of the running scan before it and of the list that opens below it.
      const width = columns - 2;
      const head = width - 2;
      return (
        <Box flexDirection="column" marginTop={1} paddingLeft={2}>
          <HeadingLines rows={headingRows(entry.title, whereItFits(entry.measured ?? '', entry.title, head), head)} />
          <Text>{onRows(entry.before.join('\n'), width)}</Text>
          {entry.severities !== undefined && entry.severities.length > 0 ? (
            <Box flexDirection="column" marginY={1}>
              <SeverityBars counts={entry.severities} width={width} />
            </Box>
          ) : null}
          <FindingRows findings={entry.findings} width={width} />
          {entry.more > 0 ? <Text>{`  ${moreFindings(entry.more, entry.findings.length)}`}</Text> : null}
          {entry.findings.length > 0 ? <Text> </Text> : null}
          {entry.remarks.map((remark, i) => (
            <Remark key={i} text={remark} width={width} />
          ))}
          <Text>{onRows(entry.after.join('\n'), width)}</Text>
        </Box>
      );
    }
    case 'tool':
      return (
        <Box paddingLeft={2}>
          <Text color={entry.ok ? theme.success : theme.error}>{entry.ok ? '└ ' : '└ failed: '}</Text>
          <Text>{`${entry.name}${entry.summary ? `: ${entry.summary}` : ''}`}</Text>
        </Box>
      );
    case 'note':
      return (
        <Box flexDirection="column" marginTop={1} paddingLeft={2}>
          <Text color={theme.note}>{onRows(entry.heading, columns - 2)}</Text>
          {entry.title !== undefined ? <Text bold>{onRows(entry.title, columns - 2)}</Text> : null}
          <Text>{onRows(entry.text, columns - 2)}</Text>
        </Box>
      );
    case 'diff':
      return (
        <Box flexDirection="column" marginTop={1} paddingLeft={2}>
          <Heading width={columns - 2}>{`${entry.title} (${diffStats(entry.diff)})`}</Heading>
          <DiffView diff={entry.diff} width={columns - 2} />
        </Box>
      );
    case 'help':
      return (
        <Box flexDirection="column" marginTop={1} paddingLeft={2} rowGap={1}>
          <Box flexDirection="column">
            <Heading width={columns - 2}>Commands</Heading>
            {entry.rows.map((row) => (
              <HelpRow key={row.command} command={row.command} summary={row.summary} columns={columns - 4} />
            ))}
          </Box>
          <Box flexDirection="column">
            <Heading width={columns - 2}>Keys</Heading>
            <Text>{onRows('Enter send · Tab complete a command · ↑↓ history · Esc stop or clear · Ctrl+C twice to exit', columns - 2)}</Text>
            {entry.chat ? <Text>{onRows('Anything that does not start with / goes to the model (own key or local model only).', columns - 2)}</Text> : null}
          </Box>
          <Text>
            {onRows(
              'HunterKai never runs the code it scans, and writes nothing into your folder and starts no agent before you say yes. An empty report does not mean the code is secure.',
              columns - 2,
            )}
          </Text>
        </Box>
      );
  }
}

/** Finished items, printed once each. */
export function Transcript({ entries, columns }: { entries: readonly TranscriptEntry[]; columns: number }): ReactNode {
  return <Static items={[...entries]}>{(entry) => <EntryView key={entry.id} entry={entry} columns={columns} />}</Static>;
}

/** Work in progress: the answer being written, tool calls in flight, what is running, hints. */
export function LiveArea({ live, busy }: { live: LiveView; busy: BusyKind | undefined }): ReactNode {
  // Read aloud, a picture that changes all the time says less than one line.
  const spoken = useIsScreenReaderEnabled();
  return (
    <Box flexDirection="column">
      {live.assistant.length > 0 ? (
        <Box marginTop={1}>
          <Text color={theme.accent}>{'● '}</Text>
          <Text>{live.assistant}</Text>
        </Box>
      ) : null}
      {live.tools.map((tool) => (
        <Box key={tool.id} paddingLeft={2}>
          <Text color={theme.accent}>{'… '}</Text>
          <Text>{`${tool.name}${tool.summary ? `: ${tool.summary}` : ''}`}</Text>
          {tool.progress !== undefined ? <Text dimColor>{`  ${tool.progress}`}</Text> : null}
        </Box>
      ))}
      {live.scan !== undefined && !spoken ? (
        <RunningScanView scan={live.scan} typing={live.typing} />
      ) : live.activity !== undefined ? (
        <Box marginTop={1}>
          <Text color={theme.accent}>{busy !== undefined ? '◆ ' : '  '}</Text>
          <Text dimColor>{live.activity}</Text>
        </Box>
      ) : null}
      {live.hint !== undefined ? <Text color={theme.warning}>{live.hint}</Text> : null}
    </Box>
  );
}

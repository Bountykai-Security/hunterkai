/**
 * The root component of the interactive app: transcript, live area, input box or overlay, and
 * the status bar.
 *
 * @module
 */

import { Box, Text, useApp, useInput, useIsScreenReaderEnabled, useStdin, useStdout, useWindowSize } from 'ink';
import { useEffect, useRef, useState, useSyncExternalStore, type ReactNode } from 'react';

import { SetupScreen } from '../onboarding/setup-screen.js';
import type { AppController, TranscriptEntry } from './app-controller.js';
import { ConfirmPrompt } from './confirm-prompt.js';
import { ConsentPrompt } from './consent-prompt.js';
import { DismissScreen } from './dismiss-screen.js';
import { FindingsBrowser } from './findings-browser.js';
import { FixApproval } from './fix-approval.js';
import { ComparisonScreen, HandoverScreen } from './handover-screens.js';
import { AIRY_ROWS, InputBox, MENU_AREA } from './input-box.js';
import { STROKES, Start, startHeight, useStrokes } from './logo.js';
import type { MenuItem } from './next-step.js';
import type { AppServices } from './services.js';
import { StatusBar, statusBarHeight } from './status-bar.js';
import { lendTerminal } from './terminal-loan.js';
import { STARTING, mayAnimate } from './terminal.js';
import { onRows, textWidth } from './text-rows.js';
import { theme } from './theme.js';
import { LiveArea, Transcript } from './transcript.js';

/** Erase the screen and the scrollback, and home the cursor (for /clear). */
const CLEAR_SCREEN = '\u001b[2J\u001b[3J\u001b[H';

/** Rows of the question above the box, with the empty one before it. */
const QUESTION_ROWS = 2;
/** Rows more on the first screen where there is room: the question, and the empty ones around the menu. */
const AIR = QUESTION_ROWS + 3;

/** Rows of the first screen with the lines below it, or nothing from the first command on: then the window scrolls with what is said. */
function firstScreenRows(entries: readonly TranscriptEntry[], columns: number, rows: number): number | undefined {
  const [first, ...lines] = entries;
  if (first?.kind !== 'banner') return undefined;
  let taken = startHeight(first, columns, rows);
  for (const line of lines) {
    if (line.kind !== 'line') return undefined;
    taken += onRows(line.text, columns - 2).split('\n').length;
  }
  return taken;
}

/**
 * What the empty box says: what Enter does, and what else there is where that fits on the same row. The
 * box would change its height with the line that is chosen in the menu below it otherwise, and the menu
 * would jump. The keys below the menu say the rest too.
 */
function invitation(does: string, width: number, chats: boolean): string {
  const enter = `Press Enter to ${does}`;
  const whole = `${enter}, ${chats ? 'ask about the code, ' : ''}or type / for commands`;
  return textWidth(whole) <= width ? whole : enter;
}

/** Props of [`App`]. */
export interface AppProps {
  controller: AppController;
  services: AppServices;
}

/** The app. */
export function App({ controller, services }: AppProps): ReactNode {
  const snapshot = useSyncExternalStore(controller.subscribe, controller.getSnapshot);
  const { exit, suspendTerminal } = useApp();
  const { stdin } = useStdin();
  const { stdout, write } = useStdout();
  const { columns, rows } = useWindowSize();
  const clears = useRef(snapshot.clears);
  /** A command typed over the results, until the input box takes it. */
  const typed = useRef('');
  /** A line was typed and sent: from then on the arrow keys walk the history, and what to do next is a list of commands. */
  const [talks, setTalks] = useState(false);
  /** The setup was opened to connect an agent. */
  const connects = useRef(false);

  useEffect(() => {
    if (snapshot.phase !== 'exiting') return undefined;
    // Not in this very moment: a drawing that still waits would write the last lines a second time.
    const soon = setTimeout(exit, 0);
    return () => clearTimeout(soon);
  }, [snapshot.phase, exit]);

  useEffect(() => {
    if (snapshot.clears !== clears.current) {
      clears.current = snapshot.clears;
      write(CLEAR_SCREEN);
    }
  }, [snapshot.clears, write]);

  useEffect(() => {
    controller.setTerminal((work) => lendTerminal(suspendTerminal, stdin, work));
  }, [controller, suspendTerminal, stdin]);

  const overlay = snapshot.overlay;
  // What an overlay may take: everything but the status bar, the hint above it and the row the
  // cursor waits on. A taller frame would push its own first rows off the screen.
  const hint = snapshot.live.hint !== undefined ? 1 : 0;
  const available = rows - 1 - hint - statusBarHeight(snapshot.status, columns);
  const height = Math.max(8, available);
  // A row that goes above the window does not come back, so the box and all around it make do with what the first screen leaves them.
  const said = firstScreenRows(snapshot.entries, columns, rows);
  const room = said === undefined ? Number.POSITIVE_INFINITY : available - said;
  const airy = rows >= AIRY_ROWS && room >= MENU_AREA + AIR;
  const withQuestion = airy && !talks;
  // The claw mark is drawn once, on the first screen, before that goes to the scrollback for good. Whatever a person does ends it.
  const readAloud = useIsScreenReaderEnabled();
  const [begun, setBegun] = useState(() => !mayAnimate(stdout as { isTTY?: boolean }, readAloud));
  const first = snapshot.entries[0];
  const beginning = first?.kind === 'banner' ? first : undefined;
  // Not while the app loads what it needs: every picture of so many rows would make that longer.
  const waits = !begun && beginning !== undefined && snapshot.phase === 'starting';
  const draws =
    !begun &&
    beginning !== undefined &&
    snapshot.phase === 'ready' &&
    snapshot.busy === undefined &&
    overlay === undefined &&
    startHeight(beginning, columns, rows) + MENU_AREA + (airy ? AIR : 1) + statusBarHeight(snapshot.status, columns) < rows;
  const strokes = useStrokes(draws);
  const drawn = beginning !== undefined && draws && strokes < STROKES ? beginning : undefined;
  useEffect(() => {
    if (beginning !== undefined && !waits && drawn === undefined) setBegun(true);
  }, [beginning, waits, drawn]);
  const choose = (item: MenuItem): void => {
    const { busy, status } = controller.getSnapshot();
    if (busy !== undefined || status.scan.state === 'looking') return;
    connects.current = item.id === 'agent';
    void controller.submit(item.command);
  };
  const scanAgain = (): void => {
    controller.closeOverlay();
    void controller.scanAgain();
  };
  /** Close what is open, and go on with the command in the input box. */
  const command = (text: string): void => {
    typed.current += text;
    controller.closeOverlay();
  };
  // With an overlay open, Ctrl+C still reaches the controller (the input box handles it otherwise).
  useInput(
    (input, key) => {
      if (key.ctrl && input === 'c') controller.interrupt();
    },
    { isActive: overlay !== undefined && snapshot.phase === 'ready' },
  );

  /** Something runs, or the last scan is being looked for: what to do next is not known yet. */
  const undecided = snapshot.busy !== undefined || snapshot.status.scan.state === 'looking';
  let main: ReactNode;
  if (overlay?.kind === 'setup') {
    main = (
      <SetupScreen
        services={services}
        settings={overlay.settings}
        features={controller.features}
        firstRun={overlay.firstRun}
        connectsAgent={connects.current}
        asksForUpdates={controller.asksForUpdates}
        onComplete={(choices, firstScan) => void controller.finishSetup(choices, firstScan)}
        onCancel={() => controller.cancelSetup(overlay.firstRun)}
      />
    );
  } else if (overlay?.kind === 'findings') {
    main = (
      <FindingsBrowser
        // The list of another scan starts at its own top: a place in the old one means nothing there.
        key={overlay.scanId}
        results={overlay}
        columns={columns}
        height={height}
        features={controller.features}
        actions={{
          close: () => controller.closeOverlay(),
          scanAgain,
          command,
          handOver: (request) => void controller.handOver(request),
          dismiss: (id, place, after) => controller.startDismissing(id, place, after),
          openAgain: (id, place) => void controller.openAgain(id, place),
          showChanges: (place) => controller.showChanges(place),
        }}
      />
    );
  } else if (overlay?.kind === 'dismiss') {
    main = <DismissScreen view={overlay.view} columns={columns} onReason={(reason) => controller.giveReason(reason)} onBack={() => controller.backToResults()} />;
  } else if (overlay?.kind === 'handover') {
    main = (
      <HandoverScreen
        view={overlay.view}
        columns={columns}
        onChoose={(target) => void controller.chooseHandover(target)}
        onBack={() => controller.backToResults()}
      />
    );
  } else if (overlay?.kind === 'comparison') {
    main = (
      <ComparisonScreen
        view={overlay.view}
        columns={columns}
        height={height}
        actions={{
          close: () => controller.closeOverlay(),
          readFindings: () => controller.backToResults(),
          handOver: () => void controller.handOver(),
          scanAgain,
          command,
        }}
      />
    );
  } else if (overlay?.kind === 'fix') {
    main = (
      <FixApproval
        key={overlay.review.findingId}
        review={overlay.review}
        columns={columns}
        height={available}
        onAnswer={(yes) => void controller.answerFix(yes)}
      />
    );
  } else if (overlay?.kind === 'consent') {
    main = (
      <ConsentPrompt
        key={overlay.review.requestId}
        review={overlay.review}
        columns={columns}
        height={available}
        onAnswer={(choice) => void controller.answerConsent(choice)}
      />
    );
  } else if (overlay?.kind === 'confirm') {
    main = <ConfirmPrompt review={overlay.review} columns={columns} height={available} onAnswer={(yes) => void controller.answerConfirm(yes)} />;
  } else {
    main = (
      <InputBox
        onSubmit={(text) => {
          connects.current = false;
          setTalks(true);
          void controller.submit(text);
        }}
        suggestions={(value) => controller.suggestions(value)}
        history={controller.history}
        onEscape={() => controller.cancel()}
        onInterrupt={() => controller.interrupt()}
        isActive
        placeholder={undecided ? 'Type / for commands' : (does, width) => invitation(does, width, controller.features.ownKeyChat)}
        next={undecided ? undefined : snapshot.next}
        onNext={() => void controller.takeNextStep()}
        asMenu={!talks}
        onChoose={choose}
        onTyping={(typing) => {
          if (typing) setBegun(true);
          controller.setTyping(typing);
        }}
        takeTyped={() => {
          const text = typed.current;
          typed.current = '';
          return text;
        }}
        room={room - (withQuestion ? QUESTION_ROWS : 0)}
      />
    );
  }

  const transcript = (
    <>
      <Transcript key={snapshot.epoch} entries={waits || drawn !== undefined ? [] : snapshot.entries} columns={columns} />
      {drawn === undefined ? null : <Start version={drawn.version} folder={drawn.folder} columns={columns} strokes={strokes} />}
    </>
  );
  // What was said stays in the terminal. A box that takes no keys yet, or none any more, would only mislead.
  if (snapshot.phase !== 'ready') {
    return (
      <Box flexDirection="column">
        {transcript}
        {snapshot.phase === 'starting' ? (
          <Box paddingLeft={waits || beginning === undefined ? 0 : 2}>
            <Text>{STARTING}</Text>
          </Box>
        ) : null}
      </Box>
    );
  }
  return (
    <Box flexDirection="column">
      {transcript}
      {overlay === undefined ? (
        <LiveArea live={snapshot.live} busy={snapshot.busy} />
      ) : snapshot.live.hint !== undefined ? (
        <Text color={theme.warning}>{snapshot.live.hint}</Text>
      ) : null}
      {overlay === undefined && snapshot.busy === undefined && withQuestion ? <Question folder={snapshot.status.repository} columns={columns} /> : null}
      {main}
      {/* While the setup asks, the state it is about to change says nothing yet. */}
      {overlay?.kind === 'setup' ? null : <StatusBar status={snapshot.status} />}
    </Box>
  );
}

/** What stands above the input box until a line was typed. The box and the menu below it answer it. */
function Question({ folder, columns }: { folder: string; columns: number }): ReactNode {
  const [before, after] = ['What do you want to do in ', '?'];
  if (textWidth(before + folder + after) > columns - 2) return null;
  return (
    <Box marginTop={1} paddingLeft={2}>
      <Text dimColor>{before}</Text>
      <Text bold>{folder}</Text>
      <Text dimColor>{after}</Text>
    </Box>
  );
}

/**
 * Renders an Ink tree on in-memory streams for component tests, and drives it with key presses.
 *
 * The fake terminal has a size of its own, so Ink never has to ask the system for one, and every frame
 * Ink writes is kept for inspection.
 */

import { EventEmitter } from 'node:events';
import type { TestContext } from 'node:test';

import { render, type Instance } from 'ink';
import type { ReactElement } from 'react';

import { PICTURE_MS } from '../../src/tui/logo.js';

/** A terminal screen that records frames. */
export class FakeStdout extends EventEmitter {
  columns: number;
  rows: number;
  readonly frames: string[] = [];
  /** Set for a stream that should look like a real terminal. */
  isTTY?: boolean;

  constructor(columns: number, rows: number) {
    super();
    this.columns = columns;
    this.rows = rows;
    // Node writes a warning into the screen from the eleventh listener of a kind on.
    this.on('newListener', (event: string | symbol) => {
      if (this.listenerCount(event) >= EventEmitter.defaultMaxListeners) throw new Error(`too many listeners for "${String(event)}" on the terminal`);
    });
  }

  write = (frame: string, encodingOrCallback?: unknown, callback?: unknown): boolean => {
    // An empty write (Ink sends one to wait for its output to flush) shows nothing new.
    if (frame !== '') this.frames.push(frame);
    // Like a real stream, report the write as done (Ink waits for it when the app exits).
    const done = typeof encodingOrCallback === 'function' ? encodingOrCallback : callback;
    if (typeof done === 'function') queueMicrotask(() => (done as () => void)());
    return true;
  };

  /** Give the window another size, as a person does who drags its edge. */
  resize(columns: number, rows: number): void {
    this.columns = columns;
    this.rows = rows;
    this.emit('resize');
  }
}

/**
 * A keyboard: `write` delivers input the way a raw-mode terminal's standard input does. Each write
 * is one chunk, and chunks wait in the stream until a reader takes them with `read()`, so input
 * that arrives before the app listens is read once it does, as on a real terminal, not lost.
 */
export class FakeStdin extends EventEmitter {
  isTTY = true;
  private readonly chunks: string[] = [];

  constructor() {
    super();
    // Like a readable stream, tell a reader that starts listening about input already waiting.
    this.on('newListener', (event: string | symbol) => {
      if (event === 'readable') process.nextTick(() => this.announce());
    });
  }

  write(data: string): void {
    this.chunks.push(data);
    this.announce();
  }

  read = (): string | null => this.chunks.shift() ?? null;

  private announce(): void {
    if (this.chunks.length > 0) this.emit('readable');
  }

  setEncoding(): void {}
  setRawMode(): void {}
  resume(): void {}
  pause(): void {}
  ref(): void {}
  unref(): void {}
}

/** A rendered tree. */
export interface Rendered {
  instance: Instance;
  stdin: FakeStdin;
  frames: string[];
  /** The latest frame (static output and the live area). */
  frame(): string;
  /**
   * Type `text` and wait for the render. Typing starts once Ink has flushed the last render,
   * so the screen on display listens for keys before it gets one.
   */
  type(text: string, waitMs?: number): Promise<void>;
  /** Type `text`, then Enter. */
  submit(text: string): Promise<void>;
  /** Give the window another size. Ink draws a `paced` tree on it at once, as it does in the app, before anything renders again. */
  resize(columns: number, rows: number): void;
  unmount(): void;
}

function pause(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/** The clock that Ink's animations go by, in the hands of a test. */
export interface StillClock {
  /** Milliseconds that the test has let pass. */
  passed: number;
}

/**
 * Stop the clock that Ink's animations go by, for the rest of the test. The next picture then comes
 * when the test lets time pass, however fast or slow the machine is.
 */
export function stillClock(t: TestContext): StillClock {
  // Whole milliseconds add up exactly. With fractions, the time since the beginning can come out
  // a hair too short for the next picture, which then never comes.
  const began = Math.ceil(performance.now());
  const clock = { passed: 0 };
  t.mock.method(performance, 'now', () => began + clock.passed);
  return clock;
}

/**
 * Wait until nothing moves any more: a second passes on `clock`, and no frame comes. An animation without
 * an end fails here. The time passes picture by picture, so what is drawn meanwhile is there to see.
 */
export async function atRest(ui: Rendered, clock: StillClock): Promise<void> {
  const deadline = Date.now() + 15_000;
  let frames = -1;
  while (frames !== ui.frames.length) {
    if (Date.now() > deadline) throw new Error(`the screen goes on moving; last frame:\n${ui.frame()}`);
    frames = ui.frames.length;
    for (let ms = 0; ms < 1000; ms += PICTURE_MS) {
      clock.passed += PICTURE_MS;
      // Ink looks at the clock again after the time of a picture at the latest.
      await pause(PICTURE_MS + 25);
    }
  }
}

/**
 * Render `tree` on a fake terminal of `columns` by `rows`. Every render is written at once, unless
 * `paced`: Ink then writes at most 30 frames a second, as it does in the app. Nothing moves by itself,
 * unless the screen says that it is a real `terminal`; one that is `readAloud` is for a screen reader.
 */
export function renderForTest(tree: ReactElement, columns = 120, rows = 40, { paced = false, terminal = false, readAloud = false } = {}): Rendered {
  const stdout = new FakeStdout(columns, rows);
  if (terminal) stdout.isTTY = true;
  const stderr = new FakeStdout(columns, rows);
  const stdin = new FakeStdin();
  const instance = render(tree, {
    stdout: stdout as unknown as NodeJS.WriteStream,
    stderr: stderr as unknown as NodeJS.WriteStream,
    stdin: stdin as unknown as NodeJS.ReadStream,
    debug: !paced,
    ...(paced ? { interactive: true } : {}),
    ...(readAloud ? { isScreenReaderEnabled: true } : {}),
    exitOnCtrlC: false,
    patchConsole: false,
  });
  const rendered: Rendered = {
    instance,
    stdin,
    frames: stdout.frames,
    frame: () => stdout.frames.at(-1) ?? '',
    async type(text: string, waitMs = 40) {
      // A component starts listening for keys in an effect that runs after its first frame is
      // written; this wait lets those effects run before the key arrives.
      await instance.waitUntilRenderFlush();
      stdin.write(text);
      await pause(waitMs);
    },
    async submit(text: string) {
      await rendered.type(text);
      await rendered.type('\r');
    },
    resize: (width, height) => stdout.resize(width, height),
    unmount() {
      instance.unmount();
      instance.cleanup();
    },
  };
  return rendered;
}

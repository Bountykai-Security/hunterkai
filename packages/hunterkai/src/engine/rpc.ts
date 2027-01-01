/**
 * JSON-RPC 2.0 over a child process's stdio, one message per line (docs/rpc.md section 1).
 *
 * One [`RpcConnection`] owns one engine process. It sends requests with increasing integer ids,
 * matches responses, applies per-request timeouts, and fails every pending request when the
 * process exits, a pipe breaks or the engine breaks the protocol. It never retries; restarts are
 * the supervisor's job.
 *
 * @module
 */

import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import { accessSync, constants } from 'node:fs';

import { errorCode, errorMessage } from '../errors.js';
import { redactor } from '../redact.js';
import {
  EngineCancelledError,
  EngineCrashedError,
  EngineProtocolError,
  EngineRpcError,
  EngineTimeoutError,
  isRefusal,
  stateDirFailure,
} from './errors.js';
import { PLATFORM_ADVICE } from './locate.js';

/** Largest line accepted from the engine (64 MiB). */
export const MAX_LINE_BYTES = 64 * 1024 * 1024;
/** Largest request line sent to the engine (1 MiB). */
export const MAX_REQUEST_BYTES = 1024 * 1024;
/** How much of the engine's stderr is kept to explain a crash. */
const STDERR_TAIL_BYTES = 16 * 1024;
/** How a Windows program ends when the system does not find a library it needs (0xC0000135). */
const WINDOWS_LIBRARY_NOT_FOUND = 3221225781;
/** How the loader of an older glibc names the version that a program needs and the system lacks. */
const GLIBC_VERSION_NOT_FOUND = /version `(GLIBC_[\w.]+)' not found \(required by /;

/** How to start the process. */
export interface SpawnSpec {
  command: string;
  args: string[];
  /** The engine's state directory. */
  cwd: string;
  env: Record<string, string>;
}

/** Options of a connection. */
export interface RpcConnectionOptions {
  /** Called for each notification from the engine. Exceptions are swallowed. */
  onNotification?: (method: string, params: unknown) => void;
  /** Largest accepted line, in bytes. */
  maxLineBytes?: number;
}

/** Options of one request. */
export interface RequestOptions {
  /** Fail after this many milliseconds in total (0 or absent: no limit). */
  timeoutMs?: number;
  /** Fail when the engine sends nothing for this many milliseconds (every message resets it). */
  idleTimeoutMs?: number;
  /** Cancels the request; the engine is stopped, since a request cannot be withdrawn. */
  signal?: AbortSignal;
}

/** How the process ended. */
export interface ExitInfo {
  code: number | null;
  signal: NodeJS.Signals | null;
}

interface Pending {
  method: string;
  resolve: (value: unknown) => void;
  reject: (error: Error) => void;
  timer: NodeJS.Timeout | undefined;
  idleTimer: NodeJS.Timeout | undefined;
  idleTimeoutMs: number;
  onAbort: (() => void) | undefined;
  signal: AbortSignal | undefined;
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** Whether this user can make `dir` the working directory of a process. */
function canEnter(dir: string): boolean {
  try {
    accessSync(dir, constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

/**
 * The error for an engine that the system did not start. When the system refused it, the error says
 * what can cause that and what to do. A working directory that cannot be entered gives the same code
 * as a file that cannot be run, so that is checked first.
 */
export function startFailure(
  error: unknown,
  { command, cwd }: Pick<SpawnSpec, 'command' | 'cwd'>,
  platform: NodeJS.Platform = process.platform,
): EngineCrashedError {
  const refused = isRefusal(error);
  if (refused && !canEnter(cwd)) return stateDirFailure(error, cwd);
  const code = errorCode(error) ?? errorMessage(error);
  let message = `the engine could not be started or its pipes failed (${code})`;
  if (platform === 'win32' && (refused || code === 'UNKNOWN')) {
    message =
      `the engine could not be started (${code}): Windows refused to run ${command}. The file is not signed by a ` +
      'publisher, and a virus scanner, the Windows security settings or a policy of your organisation can block such ' +
      'files. Allow this one there';
  } else if (code === 'EACCES') {
    message =
      `the engine could not be started (${code}): the system refused to run ${command}. The file has to be ` +
      'executable, and its disk must not be mounted with the option noexec';
  } else if (code === 'EPERM') {
    message =
      `the engine could not be started (${code}): the system refused to run ${command}. A security policy, such as a ` +
      'list of the programs that may run, can block it. Allow this file there';
  }
  return new EngineCrashedError(message, { cause: error });
}

/** A JSON-RPC connection to one engine process. */
export class RpcConnection {
  private readonly child: ChildProcessWithoutNullStreams;
  private readonly pending = new Map<number, Pending>();
  private readonly maxLineBytes: number;
  private readonly onNotification: ((method: string, params: unknown) => void) | undefined;
  private readonly decoder = new TextDecoder('utf-8', { fatal: true });
  private nextId = 1;
  private partial: Buffer[] = [];
  private partialBytes = 0;
  private stderrChunks: Buffer[] = [];
  private stderrBytes = 0;
  private failure: Error | undefined;
  private exitInfo: ExitInfo | undefined;
  private readonly exitPromise: Promise<ExitInfo>;

  /**
   * Start `spec.command` and connect to its stdio. Node.js reports that the system cannot start it
   * either at once, and then this throws an [`EngineCrashedError`], or later: requests then fail
   * with one.
   */
  static spawn(spec: SpawnSpec, options: RpcConnectionOptions = {}): RpcConnection {
    let child: ChildProcessWithoutNullStreams;
    try {
      child = spawn(spec.command, spec.args, {
        cwd: spec.cwd,
        env: spec.env,
        stdio: ['pipe', 'pipe', 'pipe'],
        shell: false,
        windowsHide: true,
      });
    } catch (error) {
      throw startFailure(error, spec);
    }
    return new RpcConnection(child, spec, options);
  }

  /** Connect to the stdio of `child`, which was started as `spec` says. */
  constructor(
    child: ChildProcessWithoutNullStreams,
    spec: Pick<SpawnSpec, 'command' | 'cwd'>,
    options: RpcConnectionOptions = {},
  ) {
    this.child = child;
    this.maxLineBytes = options.maxLineBytes ?? MAX_LINE_BYTES;
    this.onNotification = options.onNotification;
    this.exitPromise = new Promise<ExitInfo>((resolve) => {
      let settled = false;
      const done = (info: ExitInfo, error: Error | undefined): void => {
        if (settled) return;
        settled = true;
        this.exitInfo = info;
        this.fail(error ?? new EngineCrashedError(this.describeExit(info)));
        resolve(info);
      };
      child.on('error', (error) => done({ code: null, signal: null }, startFailure(error, spec)));
      child.on('close', (code, signal) => done({ code, signal }, undefined));
    });
    child.stdout.on('data', (chunk: Buffer) => this.onStdout(chunk));
    child.stderr.on('data', (chunk: Buffer) => this.onStderr(chunk));
    // A write to a dead engine surfaces as an error on stdin; the exit handler reports it.
    child.stdin.on('error', () => undefined);
    child.stdout.on('error', () => undefined);
    child.stderr.on('error', () => undefined);
  }

  /** True once the process has exited or the connection failed. */
  get closed(): boolean {
    return this.failure !== undefined;
  }

  /** Resolves when the process has exited. */
  get exited(): Promise<ExitInfo> {
    return this.exitPromise;
  }

  /** The process id, if it started. */
  get pid(): number | undefined {
    return this.child.pid;
  }

  /** The last bytes the engine wrote to stderr, redacted, for diagnostics. */
  stderrTail(): string {
    const text = Buffer.concat(this.stderrChunks).toString('utf8');
    return redactor.redact(text);
  }

  /** Send a request and wait for its result. */
  request(method: string, params: unknown, options: RequestOptions = {}): Promise<unknown> {
    if (this.failure) return Promise.reject(this.failure);
    if (options.signal?.aborted) return Promise.reject(new EngineCancelledError());
    const id = this.nextId++;
    const message: Record<string, unknown> = { jsonrpc: '2.0', id, method };
    if (params !== undefined) message.params = params;
    const line = `${JSON.stringify(message)}\n`;
    if (Buffer.byteLength(line, 'utf8') > MAX_REQUEST_BYTES) {
      return Promise.reject(new EngineProtocolError(`the ${method} request is larger than ${MAX_REQUEST_BYTES} bytes`));
    }
    return new Promise<unknown>((resolve, reject) => {
      const entry: Pending = {
        method,
        resolve,
        reject,
        timer: undefined,
        idleTimer: undefined,
        idleTimeoutMs: options.idleTimeoutMs ?? 0,
        onAbort: undefined,
        signal: options.signal,
      };
      if (options.timeoutMs !== undefined && options.timeoutMs > 0) {
        entry.timer = setTimeout(() => {
          this.stop(new EngineTimeoutError(`the engine did not answer ${method} within ${options.timeoutMs} ms`));
        }, options.timeoutMs);
      }
      if (entry.idleTimeoutMs > 0) this.armIdle(entry);
      if (options.signal) {
        entry.onAbort = () => this.stop(new EngineCancelledError(`${method} cancelled`));
        options.signal.addEventListener('abort', entry.onAbort, { once: true });
      }
      this.pending.set(id, entry);
      this.child.stdin.write(line);
    });
  }

  /**
   * Close stdin (the engine exits on end of file), wait up to `graceMs` for the process to exit,
   * then kill it.
   */
  async close(graceMs = 3000): Promise<ExitInfo> {
    if (!this.exitInfo) {
      this.child.stdin.end();
      const timer = setTimeout(() => this.kill(), graceMs);
      try {
        await this.exitPromise;
      } finally {
        clearTimeout(timer);
      }
    }
    return this.exitPromise;
  }

  /** Kill the process now. */
  kill(): void {
    if (this.exitInfo) return;
    try {
      this.child.kill('SIGKILL');
    } catch {
      // Already gone.
    }
  }

  /** Fail every pending request with `error` and kill the process. */
  stop(error: Error): void {
    this.fail(error);
    this.kill();
  }

  private describeExit(info: ExitInfo): string {
    if (info.code === WINDOWS_LIBRARY_NOT_FOUND) {
      return (
        `the engine could not be started (status ${info.code}, 0xC0000135): Windows did not find a library that it ` +
        'needs. HunterKai needs Windows 10 or newer; install the updates of Windows and try again'
      );
    }
    const messages = this.stderrTail().trim();
    const missing = GLIBC_VERSION_NOT_FOUND.exec(messages)?.[1];
    if (missing !== undefined) {
      return (
        `the engine could not be started (${missing} not found): the C library of this system, glibc, is older than ` +
        `the engine needs. ${PLATFORM_ADVICE}`
      );
    }
    const how =
      info.signal !== null ? `was killed by ${info.signal}` : `exited with status ${info.code ?? 'unknown'}`;
    const tail = messages.split('\n').slice(-5).join('\n');
    return tail ? `the engine ${how}; its last messages:\n${tail}` : `the engine ${how}`;
  }

  private fail(error: Error): void {
    if (!this.failure) this.failure = error;
    const entries = [...this.pending.values()];
    this.pending.clear();
    for (const entry of entries) {
      this.clearTimers(entry);
      entry.reject(error);
    }
  }

  private clearTimers(entry: Pending): void {
    if (entry.timer) clearTimeout(entry.timer);
    if (entry.idleTimer) clearTimeout(entry.idleTimer);
    if (entry.onAbort && entry.signal) entry.signal.removeEventListener('abort', entry.onAbort);
  }

  private armIdle(entry: Pending): void {
    if (entry.idleTimer) clearTimeout(entry.idleTimer);
    entry.idleTimer = setTimeout(() => {
      this.stop(
        new EngineTimeoutError(
          `the engine sent nothing for ${entry.idleTimeoutMs} ms during ${entry.method}; it looks hung`,
        ),
      );
    }, entry.idleTimeoutMs);
  }

  private onStderr(chunk: Buffer): void {
    this.stderrChunks.push(chunk);
    this.stderrBytes += chunk.length;
    while (this.stderrBytes > STDERR_TAIL_BYTES && this.stderrChunks.length > 1) {
      const dropped = this.stderrChunks.shift();
      this.stderrBytes -= dropped ? dropped.length : 0;
    }
    if (this.stderrBytes > STDERR_TAIL_BYTES && this.stderrChunks.length === 1) {
      const only = this.stderrChunks[0] as Buffer;
      this.stderrChunks = [only.subarray(only.length - STDERR_TAIL_BYTES)];
      this.stderrBytes = STDERR_TAIL_BYTES;
    }
  }

  private onStdout(chunk: Buffer): void {
    if (this.failure) return;
    let start = 0;
    while (start < chunk.length) {
      const newline = chunk.indexOf(0x0a, start);
      if (newline === -1) {
        const rest = chunk.subarray(start);
        this.partialBytes += rest.length;
        if (this.partialBytes > this.maxLineBytes) {
          this.stop(new EngineProtocolError(`the engine sent a line longer than ${this.maxLineBytes} bytes`));
          return;
        }
        this.partial.push(rest);
        return;
      }
      const piece = chunk.subarray(start, newline);
      start = newline + 1;
      let line = piece;
      if (this.partial.length > 0) {
        this.partial.push(piece);
        line = Buffer.concat(this.partial);
        this.partial = [];
        this.partialBytes = 0;
      }
      if (line.length > this.maxLineBytes) {
        this.stop(new EngineProtocolError(`the engine sent a line longer than ${this.maxLineBytes} bytes`));
        return;
      }
      this.onLine(line);
      if (this.failure) return;
    }
  }

  private onLine(raw: Buffer): void {
    // Any message proves the engine is alive.
    for (const entry of this.pending.values()) {
      if (entry.idleTimeoutMs > 0) this.armIdle(entry);
    }
    let bytes = raw;
    if (bytes.length > 0 && bytes[bytes.length - 1] === 0x0d) bytes = bytes.subarray(0, bytes.length - 1);
    if (bytes.length === 0) return;
    let message: unknown;
    try {
      message = JSON.parse(this.decoder.decode(bytes));
    } catch {
      this.stop(new EngineProtocolError('the engine wrote a line that is not valid UTF-8 JSON to stdout'));
      return;
    }
    if (!isObject(message) || message.jsonrpc !== '2.0') {
      this.stop(new EngineProtocolError('the engine wrote a message that is not a JSON-RPC 2.0 object'));
      return;
    }
    if (typeof message.method === 'string' && !('id' in message)) {
      if (this.onNotification) {
        try {
          this.onNotification(message.method, message.params);
        } catch {
          // A faulty listener must not break the connection.
        }
      }
      return;
    }
    const id = message.id;
    if (typeof id !== 'number' || !Number.isSafeInteger(id)) {
      this.stop(new EngineProtocolError('the engine sent a response without a valid id'));
      return;
    }
    const entry = this.pending.get(id);
    if (!entry) {
      this.stop(new EngineProtocolError(`the engine answered an unknown request id ${id}`));
      return;
    }
    const hasResult = 'result' in message;
    const hasError = 'error' in message;
    if (hasResult === hasError) {
      this.stop(new EngineProtocolError('the engine sent a response with both or neither of result and error'));
      return;
    }
    this.pending.delete(id);
    this.clearTimers(entry);
    if (hasResult) {
      entry.resolve(message.result);
      return;
    }
    const error = message.error;
    if (!isObject(error) || typeof error.code !== 'number' || typeof error.message !== 'string') {
      this.stop(new EngineProtocolError('the engine sent a malformed error object'));
      return;
    }
    const data = error.data;
    const kind = isObject(data) && typeof data.kind === 'string' ? data.kind : undefined;
    entry.reject(new EngineRpcError(entry.method, error.code, redactor.redact(error.message.slice(0, 2000)), kind));
  }
}

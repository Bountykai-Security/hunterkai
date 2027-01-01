/**
 * Supervision of the engine process: lazy start, `initialize`, crash detection, a capped number
 * of restarts, and clean shutdown.
 *
 * @module
 */

import { mkdir } from 'node:fs/promises';

import { redactor } from '../redact.js';
import { SCHEMA_VERSION, type InitializeResult, type ProgressParams } from '../types.js';
import { minimalEngineEnv } from './env.js';
import { locateGit } from './git.js';
import {
  EngineIncompatibleError,
  EngineProtocolError,
  EngineUnavailableError,
  isEngineDown,
  isRefusal,
  stateDirFailure,
} from './errors.js';
import type { LaunchSpec } from './locate.js';
import { RpcConnection, type RequestOptions, type SpawnSpec } from './rpc.js';
import { InitializeResultSchema, ProgressParamsSchema, describeIssues } from './schema.js';
import type { Env } from '../paths.js';

/** Restarts allowed in one CLI command or MCP session. */
export const MAX_RESTARTS = 3;

/** Options of a supervisor. */
export interface SupervisorOptions {
  launch: LaunchSpec;
  /** The engine's state directory (also its working directory). */
  stateDir: string;
  /** This CLI's version, sent in `initialize`. */
  clientVersion: string;
  /** The CLI's environment, from which the engine's minimal environment is built. */
  env: Env;
  platform: NodeJS.Platform;
  maxRestarts?: number;
  initializeTimeoutMs?: number;
  /** Receives every valid `progress` notification. */
  onProgress?: (progress: ProgressParams) => void;
  /** Receives a short line when the engine is restarted. */
  onRestart?: (message: string) => void;
  /** Starts a process (tests inject a fake). */
  spawn?: (spec: SpawnSpec, onNotification: (method: string, params: unknown) => void) => RpcConnection;
}

/** Options of one supervised request. */
export interface SupervisedRequestOptions extends RequestOptions {
  /** Retry once on a fresh engine when the engine died during the request (idempotent methods). */
  retry?: boolean;
}

/** Owns the engine process for one CLI command or MCP session. */
export class EngineSupervisor {
  private connection: RpcConnection | undefined;
  private starting: Promise<RpcConnection> | undefined;
  private starts = 0;
  private info: InitializeResult | undefined;
  private shuttingDown = false;
  private fatal: Error | undefined;
  private readonly options: SupervisorOptions;

  constructor(options: SupervisorOptions) {
    this.options = options;
  }

  /** How many times the engine was restarted after a failure. */
  get restarts(): number {
    return Math.max(0, this.starts - 1);
  }

  /** The engine's `initialize` result, once started. */
  get engineInfo(): InitializeResult | undefined {
    return this.info;
  }

  /** True when the running engine announced `method` (unknown before the first start). */
  supports(method: string): boolean {
    return this.info === undefined || this.info.methods.includes(method);
  }

  /** Send a request, starting (or restarting) the engine as needed. */
  async request(method: string, params: unknown, options: SupervisedRequestOptions = {}): Promise<unknown> {
    const { retry = false, ...requestOptions } = options;
    const connection = await this.connect();
    try {
      return await connection.request(method, params, requestOptions);
    } catch (error) {
      if (!isEngineDown(error)) throw error;
      this.drop(connection);
      if (!retry || this.shuttingDown || this.restarts >= this.maxRestarts()) throw error;
      const fresh = await this.connect();
      return fresh.request(method, params, requestOptions);
    }
  }

  /**
   * The Git program the engine may run for a scan of `root`: the first one on the CLI's own
   * search path, outside `root` (`git.ts`). The engine's minimal environment does not find it
   * where Git is usually installed.
   */
  gitProgram(root: string): Promise<string | undefined> {
    return locateGit(this.options.env, this.options.platform, root);
  }

  /** Ask the engine to shut down, then make sure the process is gone. Safe to call twice. */
  async shutdown(): Promise<void> {
    this.shuttingDown = true;
    const connection = this.connection ?? (await this.starting?.catch(() => undefined));
    this.connection = undefined;
    this.starting = undefined;
    if (!connection || connection.closed) return;
    try {
      await connection.request('shutdown', undefined, { timeoutMs: 5000 });
    } catch {
      // The engine may already be gone, or too old to answer; closing below handles it.
    }
    await connection.close(3000);
  }

  private maxRestarts(): number {
    return this.options.maxRestarts ?? MAX_RESTARTS;
  }

  private drop(connection: RpcConnection): void {
    connection.kill();
    if (this.connection === connection) this.connection = undefined;
  }

  private async connect(): Promise<RpcConnection> {
    if (this.shuttingDown) throw new EngineUnavailableError('the engine is shutting down');
    if (this.fatal) throw this.fatal;
    if (this.connection && !this.connection.closed) return this.connection;
    this.connection = undefined;
    if (!this.starting) {
      this.starting = this.start().finally(() => {
        this.starting = undefined;
      });
    }
    return this.starting;
  }

  private async start(): Promise<RpcConnection> {
    if (this.starts > this.maxRestarts()) {
      throw new EngineUnavailableError(
        `the engine failed ${this.starts} times in this session; not starting it again`,
      );
    }
    if (this.starts > 0) this.options.onRestart?.(`restarting the engine (restart ${this.starts} of ${this.maxRestarts()})`);
    this.starts += 1;
    try {
      await mkdir(this.options.stateDir, { recursive: true, mode: 0o700 });
    } catch (error) {
      throw isRefusal(error) ? stateDirFailure(error, this.options.stateDir) : error;
    }
    const spec: SpawnSpec = {
      command: this.options.launch.command,
      args: this.options.launch.args,
      cwd: this.options.stateDir,
      env: minimalEngineEnv(this.options.env, this.options.platform),
    };
    const onNotification = (method: string, params: unknown): void => this.onNotification(method, params);
    const connection = this.options.spawn
      ? this.options.spawn(spec, onNotification)
      : RpcConnection.spawn(spec, { onNotification });
    try {
      const raw = await connection.request(
        'initialize',
        {
          schema: SCHEMA_VERSION,
          client: { name: 'hunterkai', version: this.options.clientVersion },
          state_dir: this.options.stateDir,
        },
        { timeoutMs: this.options.initializeTimeoutMs ?? 15_000 },
      );
      const parsed = InitializeResultSchema.safeParse(raw);
      if (!parsed.success) {
        throw new EngineProtocolError(`the engine sent an invalid initialize result: ${describeIssues(parsed.error)}`);
      }
      if (parsed.data.schema !== SCHEMA_VERSION) {
        throw new EngineIncompatibleError(
          `the engine speaks schema ${redactor.redact(parsed.data.schema.slice(0, 32))} but this CLI ` +
            `speaks ${SCHEMA_VERSION}; reinstall hunterkai so both match`,
        );
      }
      this.info = parsed.data;
      this.connection = connection;
      return connection;
    } catch (error) {
      connection.kill();
      // A version mismatch will not go away by restarting.
      if (error instanceof EngineIncompatibleError) this.fatal = error;
      throw error;
    }
  }

  private onNotification(method: string, params: unknown): void {
    if (method !== 'progress' || !this.options.onProgress) return;
    const parsed = ProgressParamsSchema.safeParse(params);
    if (parsed.success) this.options.onProgress(parsed.data);
  }
}

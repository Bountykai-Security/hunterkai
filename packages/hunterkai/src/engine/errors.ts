/**
 * Errors raised while finding, starting or talking to the engine.
 *
 * @module
 */

import { EXIT, HunterkaiError, errorCode, errorMessage } from '../errors.js';
import type { RpcErrorKind } from '../types.js';

/** No engine was found for this platform. */
export class EngineNotFoundError extends HunterkaiError {
  constructor(message: string) {
    super(message, EXIT.failure);
    this.name = 'EngineNotFoundError';
  }
}

/** The engine binary failed a check (hash mismatch, bad package metadata, wrong location). */
export class EngineIntegrityError extends HunterkaiError {
  constructor(message: string) {
    super(message, EXIT.failure);
    this.name = 'EngineIntegrityError';
  }
}

/** The engine exited, could not be started, or its pipes failed. */
export class EngineCrashedError extends HunterkaiError {
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, EXIT.failure, options);
    this.name = 'EngineCrashedError';
  }
}

/** True when the system does not let this user do something. */
export function isRefusal(error: unknown): boolean {
  const code = errorCode(error);
  return code === 'EACCES' || code === 'EPERM';
}

/**
 * The error for a state directory that this user cannot open. The engine cannot start without it,
 * because it is the engine's working directory.
 */
export function stateDirFailure(error: unknown, dir: string): EngineCrashedError {
  return new EngineCrashedError(
    `the engine could not be started (${errorCode(error) ?? errorMessage(error)}): this user cannot open HunterKai's ` +
      `state directory ${dir}. It, or a directory above it, may belong to another user, for example after a run with ` +
      'sudo. Change the owner, or set HUNTERKAI_STATE_DIR to another directory',
    { cause: error },
  );
}

/** The engine did not answer in time. */
export class EngineTimeoutError extends HunterkaiError {
  constructor(message: string) {
    super(message, EXIT.failure);
    this.name = 'EngineTimeoutError';
  }
}

/** The engine broke the protocol: invalid JSON, an unexpected message or an invalid result. */
export class EngineProtocolError extends HunterkaiError {
  constructor(message: string) {
    super(message, EXIT.failure);
    this.name = 'EngineProtocolError';
  }
}

/** The engine speaks a different schema version, or lacks a method. */
export class EngineIncompatibleError extends HunterkaiError {
  constructor(message: string) {
    super(message, EXIT.failure);
    this.name = 'EngineIncompatibleError';
  }
}

/** The engine crashed too often; no more restarts in this session. */
export class EngineUnavailableError extends HunterkaiError {
  constructor(message: string) {
    super(message, EXIT.failure);
    this.name = 'EngineUnavailableError';
  }
}

/** The request was cancelled by the user. */
export class EngineCancelledError extends HunterkaiError {
  constructor(message = 'cancelled') {
    super(message, EXIT.failure);
    this.name = 'EngineCancelledError';
  }
}

/** The engine answered a request with a JSON-RPC error. */
export class EngineRpcError extends HunterkaiError {
  /** JSON-RPC error code. */
  readonly code: number;
  /** Stable error kind from `data.kind`, when the engine sent one. */
  readonly kind: RpcErrorKind | string | undefined;

  constructor(method: string, code: number, message: string, kind: string | undefined) {
    super(`engine ${method} failed: ${message}`, EXIT.failure);
    this.name = 'EngineRpcError';
    this.code = code;
    this.kind = kind;
  }
}

/**
 * True for failures after which the engine process is gone or unusable (crash, hang, protocol
 * break): a supervisor may start a new engine.
 */
export function isEngineDown(error: unknown): boolean {
  return (
    error instanceof EngineCrashedError ||
    error instanceof EngineTimeoutError ||
    error instanceof EngineProtocolError
  );
}

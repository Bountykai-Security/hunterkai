/**
 * Errors and process exit codes of the `hunterkai` CLI.
 *
 * @module
 */

/** Process exit codes. */
export const EXIT = {
  /** Success, and nothing matched `--fail-on`. */
  ok: 0,
  /** A finding matched `--fail-on`. */
  failOn: 1,
  /** A usage or configuration error: the command was not run as asked. */
  usage: 2,
  /**
   * HunterKai could not complete: engine missing or refused, crash, I/O error, not available, a stage
   * of a scan failed, or a call to the model failed and `--fail-on` counts on its answer.
   */
  failure: 3,
} as const;

/** An exit code. */
export type ExitCode = (typeof EXIT)[keyof typeof EXIT];

/** An error with a user-facing message and the exit code the CLI should end with. */
export class HunterkaiError extends Error {
  /** Exit code for this error. */
  readonly exitCode: ExitCode;

  constructor(message: string, exitCode: ExitCode = EXIT.failure, options?: { cause?: unknown }) {
    super(message, options);
    this.name = 'HunterkaiError';
    this.exitCode = exitCode;
  }
}

/** The command line or the configuration asks for something invalid (exit code 2). */
export class UsageError extends HunterkaiError {
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, EXIT.usage, options);
    this.name = 'UsageError';
  }
}

/** A command or feature this version does not provide yet (exit code 3). */
export class NotAvailableError extends HunterkaiError {
  constructor(message: string) {
    super(message, EXIT.failure);
    this.name = 'NotAvailableError';
  }
}

/** The error's message, or a generic description for non-Error values. */
export function errorMessage(error: unknown): string {
  if (error instanceof Error) return error.message;
  return typeof error === 'string' ? error : 'unknown error';
}

/** The `code` property of a Node.js system error (`ENOENT`, `EACCES`...), if any. */
export function errorCode(error: unknown): string | undefined {
  if (typeof error === 'object' && error !== null && 'code' in error) {
    const code = (error as { code?: unknown }).code;
    return typeof code === 'string' ? code : undefined;
  }
  return undefined;
}

/**
 * The fixed choices of command-line options, kept apart from the command modules so that
 * building the command line, which is all `--help` and `--version` do, loads none of them
 * (`main.ts` loads a command's module when the command runs).
 *
 * @module
 */

/** Hosts `mcp install` supports. */
export const MCP_HOSTS = ['claude-code', 'codex', 'cursor'] as const;
/** A supported host. */
export type McpHost = (typeof MCP_HOSTS)[number];

/** Output formats of `verify`. */
export const VERIFY_FORMATS = ['text', 'json'] as const;

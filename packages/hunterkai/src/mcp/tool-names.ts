/**
 * The names of the MCP tools and prompts, in one place: what the server registers, its tests and the
 * release test compare with these lists. It has no imports, so a script can read the built module alone.
 *
 * @module
 */

/** Tools that change nothing. */
export const MCP_READING_TOOLS = [
  'scan_status',
  'top_candidates',
  'get_slice',
  'coverage',
  'report',
  'routes',
  'expand',
  'guards',
  'callers',
  'list_validated',
  'compare_scans',
] as const;

/** Tools that record something in the engine's state: a scan, claims or an objection. */
export const MCP_RECORDING_TOOLS = ['scan', 'validate_finding', 'object_to_finding'] as const;

/** Every tool of the server. */
export const MCP_TOOL_NAMES: readonly string[] = [...MCP_RECORDING_TOOLS, ...MCP_READING_TOOLS];

/** Every prompt of the server: a person chooses one from the host's list of commands. */
export const MCP_PROMPT_NAMES: readonly string[] = ['fix_findings'];

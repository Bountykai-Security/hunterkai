/**
 * The rule that asks a coding agent to check its changes before it pushes them (`hunterkai init`).
 *
 * It is a constant of HunterKai, the same for every agent and true for every project. No name, path or
 * word of a project goes into it, so a folder never decides what an agent is told.
 *
 * It stands between two marks. By them HunterKai finds it again, to put the text of this version in the
 * place of an earlier one and to take it out.
 *
 * @module
 */

/** The line above the rule, and the one below it. */
export const RULE_BEGIN = '<!-- hunterkai:begin -->';
export const RULE_END = '<!-- hunterkai:end -->';

/** Where a rule counts: in the project it was written into, or in all projects of a person. */
export type RuleReach = 'project' | 'all-projects';

/** How the rule begins. Its lines fit into a window of 80 columns, frame included. */
const OPENING: Readonly<Record<RuleReach, string>> = {
  project: `This project uses HunterKai, a security scanner for Python and
JavaScript/TypeScript. Before you push a change to such code, or open a
pull request for it, do this once:`,
  'all-projects': `HunterKai is a security scanner for Python and JavaScript/TypeScript,
installed on this computer. Before you push a change to such code, or open a
pull request for it, do this once:`,
};

/** The rule with its marks, with `\n` between its lines and none after the last one. */
export function agentRule(reach: RuleReach): string {
  return `${RULE_BEGIN}
## Security check before you push

${OPENING[reach]}

1. Run \`hunterkai check\` as a single command at the top of the repository.
   It looks at what is not pushed yet, never runs the code and sends
   nothing. The last line of its answer tells the result.
2. For each finding, also one that it could not decide, read the code it
   names and the code that calls it, and decide whether it is real. A
   finding is a place to check, not a proven bug: it can be a false alarm.
3. If it is real, make the smallest change that removes the cause, and run
   the project's tests.
4. If it is not real, change nothing, and tell the user which one it is and
   why. Never hide a finding: no renaming, no ignore comment, no change in
   \`.hunterkai/\`.
5. If you changed something, commit it and do step 1 again. Then push, and
   tell the user what you fixed, what is left and what could not be checked.
   If you cannot fix a real finding safely, ask the user before you push.

If the command is missing or fails, say so and go on. Do not install
anything yourself, and do not say that the code was checked. No new findings
does not mean that the code is secure.
${RULE_END}`;
}

/**
 * True for a text that HunterKai wrote, in the form of [`agentRule`]. A version that changes the rule has
 * to know the text of the versions before it here too, or it takes that for the words of a person.
 */
export function isAgentRule(text: string): boolean {
  return (Object.keys(OPENING) as RuleReach[]).some((reach) => agentRule(reach) === text);
}

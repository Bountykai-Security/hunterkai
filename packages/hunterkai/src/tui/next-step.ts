/**
 * What a person can do next. The main screen always says it, below the input box, and Enter on an
 * empty box does the first of it, so that nobody has to know a command to go on. Until a person types
 * a command, it is a menu to choose from.
 *
 * @module
 */

import { countOf } from './finding-words.js';
import { displayLine } from './sanitize.js';

/** Something to do: what to press or type, and what it does. */
export interface NextAction {
  /** The slash command that does it. */
  readonly command: string;
  readonly does: string;
}

/** A line of the menu. */
export interface MenuItem {
  readonly id: 'hunt' | 'results' | 'agent' | 'settings';
  readonly label: string;
  /** What choosing it does, in the words after "Press Enter to". */
  readonly does: string;
  /** What stands beside the label. */
  readonly about: string;
  /** The slash command that does it. One that ends with a space is not whole: a person types the rest. */
  readonly command: string;
}

/** What to do next. */
export interface NextStep {
  /** What Enter on an empty input box does. */
  readonly enter: NextAction;
  /** What else there is to do. */
  readonly others: readonly NextAction[];
  /** The same as a menu. There is none while the next step is up to somebody else. */
  readonly menu?: readonly MenuItem[];
}

/** What the choice depends on. */
export interface NextStepFacts {
  /** The last scan: none yet, not finished, or done. */
  readonly scan: 'none' | 'stopped' | 'done';
  /** Findings in the list of the last scan. */
  readonly findings: number;
  /** What `/handover` does with them, in words; absent when there is none that an agent can get. */
  readonly giving?: string | undefined;
  /** The scan read no code, so that no findings say nothing. */
  readonly nothingChecked: boolean;
  /** The code was changed after the scan. */
  readonly outdated: boolean;
  /** A file was written for an agent that works on it now, in the folder of the last scan. */
  readonly agentIsWorking: boolean;
  /** What does the last scan again, of the same folder and in the same way. */
  readonly again: NextAction;
  /** The folder the app was opened in cannot be scanned: HunterKai's own records lie in it. */
  readonly holdsRecords?: boolean;
  /** The name of the agent that was chosen in the setup. Nothing says whether that agent has HunterKai registered. */
  readonly agent?: string | undefined;
}

const HELP: NextAction = { command: '/help', does: 'show every command' };
const FIRST_SCAN: NextAction = { command: '/scan', does: 'scan this folder' };

/** Longest command that stands beside what it does. */
const MAX_OFFERED = 32;

/** An action to type: one that cannot be read and typed as it stands there is only done by Enter. */
function offered(action: NextAction): NextAction[] {
  return action.command.length <= MAX_OFFERED && displayLine(action.command, MAX_OFFERED) === action.command ? [action] : [];
}

/** The findings of the last scan, or what else there is to know about it. */
function lastResults({ findings, nothingChecked }: NextStepFacts, read: NextAction): MenuItem {
  const line = { id: 'results', label: 'Last results' } as const;
  if (findings > 0) return { ...line, ...read, about: read.does };
  return nothingChecked
    ? { ...line, command: '/coverage', does: 'see why no code was read', about: 'nothing was checked: see why' }
    : { ...line, command: '/coverage', does: 'see which files were read', about: 'no findings: see which files were read' };
}

/** The menu. `scan`: what a scan would be now; `read`: what opens the findings. */
function menuOf(facts: NextStepFacts, scan: NextAction, read: NextAction): MenuItem[] {
  const unusable = facts.scan === 'none' && facts.holdsRecords === true;
  const hunt: MenuItem = unusable
    ? { id: 'hunt', label: 'Hunt', command: '/scan ', does: 'scan the folder of a project', about: 'scan the folder of a project: type its path' }
    : facts.scan === 'none'
      ? { id: 'hunt', label: 'Hunt', ...scan, about: `${scan.does} now, it changes nothing in it` }
      : { id: 'hunt', label: 'Hunt again', ...scan, about: scan.does };
  const { giving } = facts;
  return [
    hunt,
    ...(facts.scan === 'done' ? [lastResults(facts, read)] : []),
    giving !== undefined
      ? { id: 'agent', label: 'Fix with my agent', command: '/handover', does: giving, about: giving }
      : facts.agent !== undefined
        ? { id: 'agent', label: 'Change my agent', command: '/setup', does: 'change your coding agent', about: `now: ${facts.agent}` }
        : { id: 'agent', label: 'Connect my agent', command: '/setup', does: 'connect your coding agent', about: 'Claude Code, Codex or Cursor can fix what is found' },
    { id: 'settings', label: 'Settings', command: '/setup', does: 'open the settings', about: 'trust in this folder, mode, agent' },
  ];
}

/** The line of `menu` that a person most likely wants: the one that does what Enter does, or the first. */
export function likeliest(menu: readonly MenuItem[], enter: NextAction): MenuItem | undefined {
  return menu.find(({ command }) => command === enter.command) ?? menu[0];
}

/** What to do next. */
export function nextStep(facts: NextStepFacts): NextStep {
  const read: NextAction = { command: '/findings', does: facts.findings === 1 ? 'read the finding' : `read the ${countOf(facts.findings, 'finding')}` };
  if (facts.agentIsWorking) {
    return {
      enter: { command: '/handover check', does: 'scan again and see what is left, when your agent is done' },
      others: [...(facts.findings > 0 ? [read] : []), HELP],
    };
  }
  const scan = facts.scan === 'none' ? FIRST_SCAN : facts.again;
  const menu = menuOf(facts, scan, read);
  if (facts.scan === 'none' && facts.holdsRecords === true) {
    return { enter: HELP, others: [{ command: '/scan <folder>', does: 'scan the folder of a project' }], menu };
  }
  if (facts.scan === 'done' && facts.findings > 0) {
    const handOver: readonly NextAction[] = facts.giving === undefined ? [] : [{ command: '/handover', does: facts.giving }];
    // The findings of code that was changed since can be fixed already, or lie on other lines.
    return facts.outdated ? { enter: scan, others: [read, ...handOver, HELP], menu } : { enter: read, others: [...handOver, ...offered(scan), HELP], menu };
  }
  const others: readonly NextAction[] =
    facts.scan !== 'done'
      ? []
      : facts.nothingChecked
        ? [
            { command: '/scan <folder>', does: 'scan another folder' },
            { command: '/coverage', does: 'see why no code was read' },
          ]
        : [{ command: '/coverage', does: 'see which files were read' }];
  return { enter: scan, others: [...others, HELP], menu };
}

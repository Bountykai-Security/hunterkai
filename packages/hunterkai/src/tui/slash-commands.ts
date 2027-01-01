/**
 * Slash commands of the interactive app: the registry, input parsing and autocomplete.
 *
 * Input that starts with `/` is a command; anything else goes to the chat session. A message that
 * must start with a slash is written with two (`//etc/passwd` sends `/etc/passwd`).
 *
 * Every command parses in every version. A command that needs a feature this version ships without
 * (`features.ts`) is left out of help and autocomplete, and answers that it is not in this version.
 *
 * @module
 */

import { usesOwnModel, type AppFeatures } from '../features.js';
import { availableModes } from '../onboarding/app-settings.js';

/** Every command name, the ones a person needs first at the top. */
export const SLASH_COMMAND_NAMES = [
  'scan',
  'findings',
  'handover',
  'dismiss',
  'coverage',
  'explain',
  'audit',
  'fix',
  'setup',
  'mode',
  'routes',
  'policy',
  'baseline',
  'verify',
  'history',
  'budget',
  'model',
  'help',
  'clear',
  'exit',
] as const;

/** A command name. */
export type SlashCommandName = (typeof SLASH_COMMAND_NAMES)[number];

/** How a command is shown in help and autocomplete. */
export interface SlashCommandSpec {
  name: SlashCommandName;
  /** Argument synopsis, empty when the command takes none. */
  args: string;
  summary: string;
  /** True when the command needs at least one argument. */
  needsArgs: boolean;
  /** True when its first argument is a finding id (autocomplete offers the ids of the last scan). */
  takesFindingId: boolean;
}

function spec(name: SlashCommandName, args: string, summary: string, takesFindingId = false): SlashCommandSpec {
  return { name, args, summary, needsArgs: args.startsWith('<'), takesFindingId };
}

/** Every command, in the order help and autocomplete list them ([`listedCommands`] picks what a version offers). */
export const SLASH_COMMANDS: readonly SlashCommandSpec[] = [
  spec('scan', '[path] [--diff <base>]', 'look for weaknesses in this folder, or in another'),
  spec('findings', '', 'read the findings of the last scan'),
  spec('handover', '[<id>|file|check]', 'give findings to your coding agent, or save them', true),
  spec('dismiss', '<id> <reason> | list | remove <id>', 'close a harmless finding, with a reason', true),
  spec('coverage', '[details]', 'see which files were read, and which were not'),
  spec('explain', '<id>', 'show the evidence of a finding as the engine has it', true),
  spec('audit', '[path] [--diff <base>]', 'scan code you do not trust, without its settings'),
  spec('fix', '<id>', 'let your model propose a change, and decide on it', true),
  spec('setup', '', 'change what the setup asks: trust, mode, agent'),
  spec('mode', '[offline|byok|local|agent]', 'show or change how HunterKai works'),
  spec('routes', '[page|next|prev|pointers]', 'list the routes of a web app and their checks'),
  spec('policy', '[status|draft|accept] [outside]', 'say which checks your routes need'),
  spec('baseline', '[show]', 'accept the findings there are now, to see new ones'),
  spec('verify', '', 'work the last scan out again and compare'),
  spec('history', '[delete [all]]', 'show or delete the conversation of this folder'),
  spec('budget', '[usd]', 'show or set the spending cap'),
  spec('model', '[model id]', 'show or set the model'),
  spec('help', '', 'list the commands and the keys'),
  spec('clear', '', 'clear the screen'),
  spec('exit', '', 'leave HunterKai'),
];

/** The commands help and autocomplete list in a version with these features. */
export function listedCommands(features: AppFeatures): readonly SlashCommandSpec[] {
  const ownModel = usesOwnModel(features);
  return SLASH_COMMANDS.filter((command) => {
    switch (command.name) {
      case 'fix':
        return features.fix;
      // The spending cap, the model and the stored conversations belong to the app's own model calls.
      case 'budget':
      case 'model':
      case 'history':
        return ownModel;
      default:
        return true;
    }
  }).map((command) => (command.name === 'mode' ? { ...command, args: `[${availableModes(features).join('|')}]` } : command));
}

/** Other spellings accepted for some commands. */
const ALIASES: Readonly<Record<string, SlashCommandName>> = {
  quit: 'exit',
  q: 'exit',
  '?': 'help',
  h: 'help',
  handoff: 'handover',
};

/** Longest input the app accepts in one submission. */
export const MAX_INPUT_CHARS = 100_000;
/** Most arguments parsed for one command. */
const MAX_ARGS = 64;

/** The parsed form of one submission. */
export type ParsedInput =
  | { kind: 'empty' }
  | { kind: 'chat'; text: string }
  | { kind: 'command'; name: SlashCommandName; args: string[]; rest: string }
  | { kind: 'unknown'; name: string };

/** Look a command up by name or alias (case-insensitive). */
export function findCommand(name: string): SlashCommandSpec | undefined {
  const lower = name.toLowerCase();
  const resolved = (ALIASES[lower] ?? lower) as SlashCommandName;
  return SLASH_COMMANDS.find((c) => c.name === resolved);
}

/** Parse one submission from the input box. */
export function parseInput(raw: string): ParsedInput {
  const text = raw.length > MAX_INPUT_CHARS ? raw.slice(0, MAX_INPUT_CHARS) : raw;
  const trimmed = text.trim();
  if (trimmed.length === 0) return { kind: 'empty' };
  if (!trimmed.startsWith('/')) return { kind: 'chat', text: trimmed };
  if (trimmed.startsWith('//')) return { kind: 'chat', text: trimmed.slice(1) };
  const body = trimmed.slice(1);
  const match = /^(\S*)\s*([\s\S]*)$/.exec(body);
  const name = match?.[1] ?? '';
  const rest = (match?.[2] ?? '').trim();
  const command = findCommand(name);
  if (!command) return { kind: 'unknown', name };
  const args = rest.length === 0 ? [] : rest.split(/\s+/).slice(0, MAX_ARGS);
  return { kind: 'command', name: command.name, args, rest };
}

/** One word of what follows a command. */
export interface TypedWord {
  /** What it says, without the quotes around it and the backslashes in it. */
  readonly text: string;
  /** Quotes or a backslash say where it ends: it is no option, and what follows is another word. */
  readonly exact: boolean;
  /** Where it stands in the text. */
  readonly from: number;
  readonly to: number;
}

const SPACE = /\s/;

/**
 * The words of `rest`, as a shell takes them: `"my shop"` is one word, and so is `my\ shop`, except on
 * Windows, where a backslash separates folders. A quote that is never closed is a letter like others.
 */
export function typedWords(rest: string, platform: NodeJS.Platform): TypedWord[] {
  const words: TypedWord[] = [];
  /** Quotes that are not closed anywhere after the word looked at. */
  const open = new Set<string>();
  /** The place of the quote that ends the word that begins at `from`. */
  const closing = (quote: string, from: number): number | undefined => {
    if ((quote !== '"' && quote !== "'") || open.has(quote)) return undefined;
    for (let at = rest.indexOf(quote, from + 1); at >= 0; at = rest.indexOf(quote, at + 1)) {
      if (at + 1 === rest.length || SPACE.test(rest.charAt(at + 1))) return at;
    }
    open.add(quote);
    return undefined;
  };
  for (let at = 0; at < rest.length; ) {
    if (SPACE.test(rest.charAt(at))) {
      at += 1;
      continue;
    }
    const from = at;
    const end = closing(rest.charAt(from), from);
    if (end !== undefined) {
      at = end + 1;
      words.push({ text: rest.slice(from + 1, end), exact: true, from, to: at });
      continue;
    }
    let text = '';
    let exact = false;
    for (; at < rest.length && !SPACE.test(rest.charAt(at)); at += 1) {
      // A terminal writes a backslash before what a shell would read as more than a letter.
      if (platform !== 'win32' && rest.charAt(at) === '\\' && /[^A-Za-z0-9]/.test(rest.charAt(at + 1))) {
        exact = true;
        at += 1;
      }
      text += rest.charAt(at);
    }
    words.push({ text, exact, from, to: at });
  }
  return words;
}

/** `text`, for example a path, as it is typed after a command, so that [`typedWords`] reads it as one word again. */
export function asWord(text: string, platform: NodeJS.Platform): string {
  const [word, ...more] = typedWords(text, platform);
  if (more.length === 0 && word?.text === text && !word.exact && !text.startsWith('-')) return text;
  const quote = ['"', "'"].find((mark) => !text.includes(mark));
  // A path with both kinds of quotes does not exist on Windows, where a backslash would not do.
  return quote === undefined ? text.replace(/[^A-Za-z0-9]/gu, '\\$&') : `${quote}${text}${quote}`;
}

/** One autocomplete suggestion. */
export interface Suggestion {
  /** The whole input after accepting the suggestion. */
  value: string;
  /** What the list shows. */
  label: string;
  /** A short description. */
  hint: string;
  /** The command with what it takes, when it takes something. */
  usage?: string;
  /** True when accepting it leaves a complete command that can run as is. */
  complete: boolean;
}

/** What `/handover` takes besides an id. */
const HANDOVER_WORDS: ReadonlyArray<{ word: string; value: string; hint: string }> = [
  { word: 'all', value: '/handover', hint: 'the findings to look at first, for your coding agent' },
  { word: 'file', value: '/handover file', hint: 'save them as a file' },
  { word: 'check', value: '/handover check', hint: 'scan again and see what is left of them' },
];

/**
 * Suggestions for the input as typed so far: command names while the first word is typed, and
 * finding ids of the last scan for the first argument of `/explain`, `/handover`, `/fix` and `/dismiss`. Only
 * commands of a version with `features` are suggested. Every match is returned; the menu scrolls.
 * `findingWords` says what a finding is, by its id.
 */
export function suggest(input: string, findingIds: readonly string[], features: AppFeatures, findingWords: ReadonlyMap<string, string> = new Map()): Suggestion[] {
  if (!input.startsWith('/') || input.startsWith('//') || input.includes('\n')) return [];
  const body = input.slice(1);
  const space = body.search(/\s/);
  const listed = listedCommands(features);
  if (space === -1) {
    const prefix = body.toLowerCase();
    return listed
      .filter((c) => c.name.startsWith(prefix))
      .map((c) => ({
        value: c.args.length > 0 ? `/${c.name} ` : `/${c.name}`,
        label: `/${c.name}`,
        hint: c.summary,
        ...(c.args.length > 0 ? { usage: `/${c.name} ${c.args}` } : {}),
        complete: !c.needsArgs,
      }));
  }
  const command = findCommand(body.slice(0, space));
  if (!command?.takesFindingId || !listed.some((c) => c.name === command.name)) return [];
  const after = body.slice(space).replace(/^\s+/, '');
  if (/\s/.test(after)) return [];
  const prefix = after.toLowerCase();
  const typed = (choice: string): boolean => choice.toLowerCase().startsWith(prefix) && choice.toLowerCase() !== prefix;
  const words = command.name === 'handover' && findingIds.length > 0 ? HANDOVER_WORDS.filter(({ word }) => typed(word)) : [];
  const ids = findingIds.filter(typed).map((id) => ({
    value: command.name === 'dismiss' ? `/${command.name} ${id} ` : `/${command.name} ${id}`,
    label: id,
    hint: findingWords.get(id) ?? '',
    complete: command.name !== 'dismiss',
  }));
  return [...words.map(({ word, value, hint }) => ({ value, label: word, hint, complete: true })), ...ids];
}

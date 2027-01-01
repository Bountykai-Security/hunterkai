/**
 * What a person reads about versions of HunterKai: that HunterKai asks npm, that the publisher
 * withdrew the installed version, and that there is a newer one.
 *
 * The answer of npm is data from the network. A version is shown, and put into the command that
 * installs it, only when it is a strict version number. The publisher's own words are cleaned of
 * everything a terminal would act on, shortened, and put between quotation marks.
 *
 * @module
 */

import { stripEscapeSequences } from '../tui/sanitize.js';
import type { Answer } from './kept.js';
import { isNewer, isVersion } from './version.js';

const WHAT_IS_ASKED =
  'whether there is a newer version. It sends nothing about you or your code. ' +
  'Switch it off: hunterkai config set updates.check false';

/** What the person reads in the first run, in which HunterKai asks nothing. */
export const FIRST_NOTICE = `From the next run on, HunterKai asks npm once a day ${WHAT_IS_ASKED}`;

/** The same in the setup of the app, which can be opened again later. */
export const SETUP_NOTICE = `Once a day, HunterKai asks npm ${WHAT_IS_ASKED}`;

/** On Windows, cmd.exe starts a program called npm from the current folder before the one that is installed. */
const WHERE_TO_TYPE = 'Type it in your home folder, not inside a repository you do not trust.';

/** Where the publisher says what changed in each version. */
const RELEASES = 'https://github.com/Bountykai-Security/hunterkai/releases';

/** The most characters shown of the publisher's message. */
const MAX_MESSAGE_CHARS = 200;

/** White space of any kind, and every character that a terminal acts on or that is not visible. */
const NOT_VISIBLE = /[\s\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]+/gu;

/** News about the installed version, line by line. */
export interface UpdateNews {
  /** The publisher withdrew the installed version. This comes first. */
  readonly warning?: string;
  /** There is a newer version. */
  readonly available?: string;
  /** The command that installs it. A person runs it: HunterKai never installs anything. */
  readonly update?: string;
  /** Where to type that command, on Windows. */
  readonly where?: string;
  /** Where to read more. */
  readonly releases: string;
}

/** The publisher's message as one short line without anything a terminal would act on. */
function cleanMessage(text: string): string {
  const line = stripEscapeSequences(text).replace(NOT_VISIBLE, ' ').replaceAll('"', "'").trim();
  const characters = [...line];
  if (characters.length <= MAX_MESSAGE_CHARS) return line;
  return `${characters.slice(0, MAX_MESSAGE_CHARS - 1).join('')}…`;
}

/** The news in the last answer for the installed version, or `undefined` when there is none. */
export function updateNews(installed: string, answer: Answer | undefined, platform: NodeJS.Platform): UpdateNews | undefined {
  if (answer === undefined || !isVersion(installed)) return undefined;
  const news: { warning?: string; available?: string; update?: string; where?: string } = {};
  // An answer from before an update says nothing about the version that is installed now.
  if (answer.withdrawn !== undefined && answer.installed === installed) {
    const message = answer.withdrawn === true ? '' : cleanMessage(answer.withdrawn);
    news.warning =
      `Warning: the publisher of HunterKai has withdrawn version ${installed}, which you have.` +
      (message === '' ? '' : ` The message: "${message}"`);
  }
  if (isNewer(answer.latest, installed)) {
    news.available = `HunterKai ${answer.latest} is available, you have ${installed}.`;
    news.update = `Update: npm install -g hunterkai@${answer.latest}`;
    if (platform === 'win32') news.where = WHERE_TO_TYPE;
  }
  if (news.warning === undefined && news.available === undefined) return undefined;
  return { ...news, releases: `Release notes: ${RELEASES}` };
}

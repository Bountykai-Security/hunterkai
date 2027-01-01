/**
 * Whether there is a newer version of HunterKai, and whether the publisher withdrew the installed
 * one. This is the only network access HunterKai has of its own, and it has strict limits:
 *
 * - only for a person who sits in front of it: standard output and standard error are terminals, it
 *   is no CI run, and no agent host started HunterKai. The callers say which commands take part;
 * - never when it is switched off, with `updates.check` in the user's configuration or with one of
 *   two environment variables. A folder that is scanned has no say in it;
 * - never before the person was told, in an earlier run;
 * - at most one request in 24 hours, a failed one included;
 * - beside the command: it never waits for the answer, and nothing that goes wrong here shows.
 *
 * What is shown comes from the last answer, which is kept (`kept.ts`).
 *
 * @module
 */

import type { CommandContext } from '../commands/context.js';
import { agentHostMarker } from '../commands/dismiss.js';
import { loadConfig } from '../config.js';
import { getEnv } from '../paths.js';
import { changeKept, parseAnswer, readKept, type Answer, type Kept } from './kept.js';
import { updateNews, type UpdateNews } from './news.js';
import { askNpm, type Question } from './question.js';
import { isVersion } from './version.js';

/** The time between two requests. */
const DAY_MS = 24 * 60 * 60 * 1000;

/** The time until the next attempt when the command ended before the request was sent. */
const RETRY_MS = 60 * 60 * 1000;

/** Environment variables that switch the question off, whatever their value: our own, and the one many programs know. */
const OFF_VARIABLES = ['HUNTERKAI_NO_UPDATE_CHECK', 'NO_UPDATE_NOTIFIER'] as const;

/** True when a person reads what HunterKai writes and did not switch the question off. */
async function mayAsk({ io, dirs }: CommandContext): Promise<boolean> {
  if (io.stdout.isTTY !== true || io.stderr.isTTY !== true) return false;
  if ((getEnv(io.env, 'CI', io.platform) ?? '') !== '' || agentHostMarker(io.env) !== undefined) return false;
  if (OFF_VARIABLES.some((name) => getEnv(io.env, name, io.platform) !== undefined)) return false;
  // A configuration that cannot be read may say that it is switched off: loading it then fails, and nothing is asked.
  return (await loadConfig(dirs().config)).updates?.check !== false;
}

/** The question to npm in one run of HunterKai, and the news from the last answer. */
export class UpdateCheck {
  /** True when the person was told in an earlier run that HunterKai asks npm. */
  readonly personKnows: boolean;

  private answer: Answer | undefined;
  private question: Question | undefined;
  /** What goes on beside the command. Neither rejects. */
  private asking: Promise<unknown> | undefined;
  private telling: Promise<unknown> | undefined;
  private closed = false;

  private constructor(
    private readonly ctx: CommandContext,
    private readonly stateDir: string,
    private readonly kept: Kept | undefined,
  ) {
    this.personKnows = kept !== undefined;
    this.answer = kept?.answer;
  }

  /** Read what is kept. `undefined` when this run neither asks nor says anything. Never rejects. */
  static async open(ctx: CommandContext): Promise<UpdateCheck | undefined> {
    try {
      if (!isVersion(ctx.pkg.version) || !(await mayAsk(ctx))) return undefined;
      const stateDir = ctx.dirs().state;
      return new UpdateCheck(ctx, stateDir, await readKept(stateDir));
    } catch {
      return undefined;
    }
  }

  /** What the last answer says about the installed version. */
  get news(): UpdateNews | undefined {
    return updateNews(this.ctx.pkg.version, this.answer, this.ctx.io.platform);
  }

  /** Note that the person was told just now: later runs may ask, this one does not. */
  personWasTold(): void {
    if (this.personKnows) return;
    const next_question_at = this.after(0);
    this.telling ??= changeKept(this.stateDir, (kept) => (kept === undefined ? { version: 1, next_question_at } : undefined));
  }

  /**
   * Ask npm when it is time. `onNews` is called when the answer says something new. The promise ends
   * with the question and never rejects. Nobody has to wait for it, and no command does.
   */
  async ask(onNews: (news: UpdateNews) => void = () => undefined): Promise<void> {
    if (this.closed || this.kept === undefined || !this.isDue(this.kept)) return;
    this.asking ??= this.askWhenFirst(onNews).catch(() => undefined);
    await this.asking;
  }

  /** Drop a question that is still open, and finish writing. */
  async close(): Promise<void> {
    this.closed = true;
    this.question?.drop();
    await Promise.all([this.asking, this.telling]);
  }

  private async askWhenFirst(onNews: (news: UpdateNews) => void): Promise<void> {
    // Of several runs at the same time, the first to get here asks. The others find a later time.
    const mine = await this.change((kept) => (this.isDue(kept) ? { ...kept, next_question_at: this.after(RETRY_MS) } : undefined));
    if (!mine || this.closed) return;
    const installed = this.ctx.pkg.version;
    this.question = askNpm({
      installed,
      directory: this.stateDir,
      env: this.ctx.io.env,
      platform: this.ctx.io.platform,
      beforeSending: () => this.change((kept) => ({ ...kept, next_question_at: this.after(DAY_MS) })),
      ...(this.ctx.deps.updateRegistry === undefined ? {} : { registry: this.ctx.deps.updateRegistry }),
    });
    const answer = parseAnswer(installed, await this.question.answer);
    if (this.closed) return;
    const known = JSON.stringify(this.news);
    if (answer !== undefined) this.answer = answer;
    // A failure counts like an answer: a computer without a network does not try with every command.
    await this.change((kept) => ({ ...kept, next_question_at: this.after(DAY_MS), ...(answer === undefined ? {} : { answer }) }));
    if (this.news !== undefined && JSON.stringify(this.news) !== known) onNews(this.news);
  }

  /** Change what is kept, unless it is gone. */
  private change(change: (kept: Kept) => Kept | undefined): Promise<boolean> {
    return changeKept(this.stateDir, (kept) => (kept === undefined ? undefined : change(kept)));
  }

  /** The time `ms` from now. */
  private after(ms: number): string {
    return new Date(this.ctx.io.now().getTime() + ms).toISOString();
  }

  /**
   * True when the time for a question has come. Nobody waits for a time more than two days ahead: a
   * clock that was wrong gave it. A clock that is set back by less brings no second question.
   */
  private isDue(kept: Kept): boolean {
    const wait = Date.parse(kept.next_question_at) - this.ctx.io.now().getTime();
    return wait <= 0 || wait > 2 * DAY_MS;
  }
}

// Fails when the price table a release would ship was not taken in the last 7 days.
//
// A released table is warned about 30 days after its date and refused 90 days after it, so its age
// on release day is taken off the time a release can price calls. Run it in the release workflow
// before anything is published. When it fails: take every price again from the provider's price
// list, correct what changed, and set `date` to that day. Never change the date alone.
//
// Usage: node packages/hunterkai/scripts/check-price-date.mjs [<price table>]

import { existsSync, realpathSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

/** The oldest table a release may ship, in whole days. */
export const MAX_RELEASE_AGE_DAYS = 7;

const DAY_MS = 24 * 60 * 60 * 1000;

/**
 * What is wrong with releasing a table dated `date` at `now`, or `undefined`. Days are counted in
 * UTC, as HunterKai counts them; a date one day ahead is a table taken today east of UTC.
 */
export function priceDateProblem(date, now) {
  const taken = typeof date === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(date) ? Date.parse(`${date}T00:00:00Z`) : Number.NaN;
  if (Number.isNaN(taken) || new Date(taken).toISOString().slice(0, 10) !== date) {
    return 'its "date" is not a date written YYYY-MM-DD';
  }
  const age = Math.floor((now.getTime() - taken) / DAY_MS);
  if (age < -1) return `it is dated ${date}, in the future`;
  if (age > MAX_RELEASE_AGE_DAYS) {
    return `it is dated ${date}, ${age} days ago; a release ships prices taken in the last ${MAX_RELEASE_AGE_DAYS} days`;
  }
  return undefined;
}

/**
 * True when this file was started as the program rather than imported. Real paths are compared:
 * Node.js names a module by its real path but leaves the program's path as it was typed, so in a
 * repository reached through a link the two differ, and the check would pass without running.
 */
function isMain() {
  const program = process.argv[1];
  if (program === undefined || !existsSync(program)) return false;
  return realpathSync(program) === realpathSync(fileURLToPath(import.meta.url));
}

if (isMain()) {
  const file = path.resolve(process.argv[2] ?? path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'prices.json'));
  let problem;
  let date;
  try {
    date = JSON.parse(await readFile(file, 'utf8'))?.date;
    problem = priceDateProblem(date, new Date());
  } catch (error) {
    problem = error instanceof Error ? error.message : String(error);
  }
  if (problem === undefined) {
    console.log(`check-price-date: ok, the prices were taken on ${date}`);
  } else {
    console.error(`check-price-date: ${file} cannot be released: ${problem}`);
    process.exitCode = 1;
  }
}

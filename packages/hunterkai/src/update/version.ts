/**
 * Version numbers, as Semantic Versioning 2.0.0 writes and orders them.
 *
 * A version that npm names becomes part of a command HunterKai prints. So only a strict version
 * number counts: digits, letters, dots and hyphens in the one order the rules allow, with nothing
 * before and nothing after it. Build metadata (`+…`) is refused as well: npm publishes no version
 * with it.
 *
 * @module
 */

/** The longest version number accepted. */
const MAX_VERSION_CHARS = 64;

/** `major.minor.patch`, then the identifiers of a pre-release after a hyphen. */
const VERSION = /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/;

const NUMBER = /^[0-9]+$/;

/** The parts of a version number. Numbers stay text: they may be longer than a number can hold. */
interface Version {
  readonly release: readonly string[];
  readonly prerelease: readonly string[];
}

function parse(text: unknown): Version | undefined {
  if (typeof text !== 'string' || text.length > MAX_VERSION_CHARS) return undefined;
  const match = VERSION.exec(text);
  if (match === null) return undefined;
  const prerelease = match[4]?.split('.') ?? [];
  if (prerelease.some((part) => NUMBER.test(part) && part.length > 1 && part.startsWith('0'))) return undefined;
  return { release: match.slice(1, 4).map(String), prerelease };
}

/** Compare two whole numbers without leading zeros. */
function compareNumbers(a: string, b: string): number {
  if (a.length !== b.length) return a.length - b.length;
  return a === b ? 0 : a < b ? -1 : 1;
}

/** Compare two identifiers of a pre-release: numbers by value and before words, words by their characters. */
function compareIdentifiers(a: string, b: string): number {
  const numbers = [NUMBER.test(a), NUMBER.test(b)];
  if (numbers[0] && numbers[1]) return compareNumbers(a, b);
  if (numbers[0] !== numbers[1]) return numbers[0] ? -1 : 1;
  return a === b ? 0 : a < b ? -1 : 1;
}

function compare(a: Version, b: Version): number {
  for (const [i, part] of a.release.entries()) {
    const order = compareNumbers(part, b.release[i] ?? '0');
    if (order !== 0) return order;
  }
  // A pre-release comes before its release.
  if (a.prerelease.length === 0 || b.prerelease.length === 0) return b.prerelease.length - a.prerelease.length;
  for (const [i, part] of a.prerelease.entries()) {
    const other = b.prerelease[i];
    if (other === undefined) return 1;
    const order = compareIdentifiers(part, other);
    if (order !== 0) return order;
  }
  return a.prerelease.length - b.prerelease.length;
}

/** True when `text` is a strict version number. */
export function isVersion(text: unknown): text is string {
  return parse(text) !== undefined;
}

/** True when both are strict version numbers and `candidate` comes after `installed`. */
export function isNewer(candidate: unknown, installed: unknown): boolean {
  const [a, b] = [parse(candidate), parse(installed)];
  return a !== undefined && b !== undefined && compare(a, b) > 0;
}

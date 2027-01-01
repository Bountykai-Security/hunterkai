/**
 * Colours of the interactive app, by role. Every colour of the app comes from here.
 *
 * The brand has one colour, an orange. What says that something is good, risky or broken uses the
 * terminal's own green, yellow and red, and ordinary text has no colour of its own: the terminal chose
 * those to be read on its background, which can be light or dark. A badge and a key bring their
 * background with them, so they set the colour of their letters as well.
 *
 * Ink turns colours off when the terminal does not support them; `NO_COLOR` in the environment, set to
 * anything but an empty value, turns them off as well (Ink does not read it). Bold, dim and inverse
 * text are not colours and stay: together with marks and words they say all that a colour says.
 *
 * @module
 */

import { Text, renderToString } from 'ink';
import { createElement } from 'react';

import { getEnv, type Env } from '../paths.js';
import type { Severity } from '../types.js';

/** How many colours a terminal has: every colour, the 256 of a palette, or the 16 with names. */
export type ColourDepth = 'every' | '256' | '16';

/** One colour as each kind of terminal gets it. Left to itself, Ink would turn an orange into a red. */
interface Shade {
  readonly every: string;
  /** Its place in the palette of 256 colours. */
  readonly of256: number;
  readonly of16: string;
}

const BRAND: Shade = { every: '#FF6B00', of256: 208, of16: 'yellowBright' };

/** The rows of the logo, with the light from above. */
const LOGO: readonly Shade[] = [
  { every: '#FF9A4D', of256: 215, of16: 'yellowBright' },
  { every: '#FF7E1F', of256: 208, of16: 'yellowBright' },
  { every: '#FF6B00', of256: 202, of16: 'yellowBright' },
  { every: '#E05A00', of256: 166, of16: 'yellowBright' },
];

/** The letters on a badge and on a key. */
const DARK: Shade = { every: '#14110E', of256: 233, of16: 'black' };

const SEVERITIES: Readonly<Record<Severity, Shade>> = {
  critical: { every: '#FF4D4D', of256: 203, of16: 'redBright' },
  high: { every: '#FF9F43', of256: 215, of16: 'yellow' },
  medium: { every: '#F7D154', of256: 221, of16: 'yellowBright' },
  low: { every: '#7FB7FF', of256: 111, of16: 'cyanBright' },
  info: { every: '#C9C2B8', of256: 250, of16: 'white' },
};

/** What the terminal has; undefined while colours are off. */
let depth: ColourDepth | undefined = 'every';

/** Whether the environment allows colours. */
export function coloursAllowed(env: Env, platform: NodeJS.Platform): boolean {
  return (getEnv(env, 'NO_COLOR', platform) ?? '') === '';
}

/** How many colours Ink writes on this terminal. It finds that out for itself and says it to nobody, so it is asked to draw one. */
function depthOfInk(): ColourDepth {
  const drawn = renderToString(createElement(Text, { color: BRAND.every }, '/'));
  return drawn.includes('[38;2;') ? 'every' : drawn.includes('[38;5;') ? '256' : '16';
}

/** Turn the app's colours on or off, before the first screen is drawn. `known`: how many the terminal has. */
export function setColours(on: boolean, known?: ColourDepth): void {
  depth = on ? (known ?? depthOfInk()) : undefined;
}

/** `shade` as this terminal gets it. */
function shown(shade: Shade): string | undefined {
  switch (depth) {
    case 'every':
      return shade.every;
    case '256':
      return `ansi256(${shade.of256})`;
    case '16':
      return shade.of16;
    case undefined:
      return undefined;
  }
}

/** A colour that the terminal gives itself. */
function own(name: string): string | undefined {
  return depth === undefined ? undefined : name;
}

/** The look of text that brings its background with it: spread it into a `<Text>`. */
export interface Filled {
  readonly color?: string | undefined;
  readonly backgroundColor?: string | undefined;
  readonly inverse?: boolean;
  readonly bold: boolean;
}

/** Dark letters on `shade`; without colours the letters and the background change places. */
function filled(shade: Shade): Filled {
  if (depth === undefined) return { inverse: true, bold: true };
  // Terminals with 16 colours draw bold black as grey, which is hard to read on a colour.
  return { color: shown(DARK), backgroundColor: shown(shade), bold: depth !== '16' };
}

/** Colours by role, undefined while colours are off. */
export const theme = {
  /** The logo, the claw mark and the name. */
  get brand() {
    return shown(BRAND);
  },
  /** What is selected, what is running, and where to type. */
  get accent() {
    return shown(BRAND);
  },
  get success() {
    return own('green');
  },
  get warning() {
    return own('yellow');
  },
  get error() {
    return own('red');
  },
  /** Lines and frames. Text of less weight is dim instead: its colour stays the terminal's own. */
  get muted() {
    return own('gray');
  },
  get note() {
    return own('magenta');
  },
  get added() {
    return own('green');
  },
  get removed() {
    return own('red');
  },
  get hunk() {
    return own('cyan');
  },
  /** A key to press, and the name in the status bar. */
  get keyHint(): Filled {
    return filled(BRAND);
  },
  /** The colours of the logo's rows, from the first to the last. */
  get logo(): ReadonlyArray<string | undefined> {
    return LOGO.map(shown);
  },
};

/** How bad a finding is, as a badge. The word on it says the same without colours. */
export function badge(severity: Severity): Filled {
  return filled(SEVERITIES[severity]);
}

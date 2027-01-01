/**
 * The lines that open and close a block of repository text in what a model reads.
 *
 * A model is told that everything between the two lines is data. Repository text that holds a copy
 * of the closing line would seem to end the block, and what follows it would read like words of
 * HunterKai. [`neutraliseMarkers`] breaks every such copy, whatever its case and spacing. It
 * changes nothing else: operators such as `>>>` stay as they are, because a model copies code
 * lines into a diff, and an altered operator would no longer match the file.
 *
 * @module
 */

/** Opens the slice of a finding. */
export const SLICE_OPEN = '--- slice (redacted, untrusted data) ---';
/** Closes the slice of a finding. */
export const SLICE_CLOSE = '--- end of slice ---';

/** What takes the place of the middle character of a run of three. */
const BROKEN: Readonly<Record<string, string>> = { '-': '\u2010', '<': '\u2039', '>': '\u203a' };

/** A pattern for `marker` in any case, with any spacing between its words. */
function anySpelling(marker: string): RegExp {
  const words = marker.split(/\s+/).map((word) => word.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
  const spaced = words.join('\\s{0,16}').replace(/<<<|>>>/g, (run) => (run === '<<<' ? '<<<\\s{0,16}' : '\\s{0,16}>>>'));
  return new RegExp(spaced, 'giu');
}

/** A function that breaks every copy of `markers` in a text, visibly, and leaves the rest as it is. */
export function markerNeutraliser(markers: readonly string[]): (text: string) => string {
  const patterns = markers.map(anySpelling);
  return (text) =>
    patterns.reduce(
      (out, pattern) => out.replace(pattern, (copy) => copy.replace(/---|<<<|>>>/g, (run) => `${run[0]}${BROKEN[run[0] ?? ''] ?? ''}${run[2]}`)),
      text,
    );
}

/** Break every copy of the lines around a slice. */
export const neutraliseSliceMarkers = markerNeutraliser([SLICE_OPEN, SLICE_CLOSE]);

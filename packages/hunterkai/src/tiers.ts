/**
 * Tier lists on the command line (`--show`, `--fail-on`, `--sarif-include`).
 *
 * @module
 */

import { UsageError } from './errors.js';
import { TIERS, isRenderableTier, type Tier } from './types.js';

/** The tier names a user may give: every renderable tier. */
export const SELECTABLE_TIERS: readonly Tier[] = TIERS.filter(isRenderableTier);

/** Severities: not tiers, but the natural first try. */
const SEVERITIES: ReadonlySet<string> = new Set(['critical', 'high', 'medium', 'low', 'info']);

/** An example that covers the findings an offline scan lists by default. */
const EXAMPLE_TIERS = 'candidate,misuse-present';

/** What the tiers mean, for the help text of the options that take them. */
export const TIERS_HELP = `
Tiers (for --show, --fail-on and --sarif-include):
  candidate         a path from outside data to a dangerous call: a place to check, not a proved bug
  misuse-present    a risky call or setting; not a claim that it can be exploited
  validated         a model judged the path, and its claims agree with the engine's evidence
  validated-policy  not given in this version: a route that breaks a policy you accepted is
                    plausible, so name that tier (it holds every other uncertain finding too)
  agent-observed    your agent host judged the path, and the engine checked its claims
  plausible         something makes the finding uncertain; hidden by default
  assist            a pointer for review, not a vulnerability claim
  unresolved        not given in this version: a finding that a model objects to keeps its tier,
                    and the objection stands beside it
  suppressed        ruled out, with an engine certificate
A tier is not a severity. To fail on what an offline scan lists by default:
  --fail-on ${EXAMPLE_TIERS}`;

/**
 * Parse a comma-separated tier list. Accepts tier names as the engine writes them
 * (`misuse-present`, `candidate`...), `all` and `none`. Returns the tiers in rank order, without
 * duplicates.
 */
export function parseTierList(value: string, option: string): Tier[] {
  const names = value
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter((s) => s.length > 0);
  if (names.length === 0) {
    throw new UsageError(`${option} needs at least one tier (or "none")`);
  }
  const chosen = new Set<Tier>();
  for (const name of names) {
    if (name === 'all') {
      for (const t of SELECTABLE_TIERS) chosen.add(t);
      continue;
    }
    if (name === 'none') continue;
    if (name === 'confirmed') {
      throw new UsageError(`${option}: the Confirmed tier does not exist in this version`);
    }
    const tier = SELECTABLE_TIERS.find((t) => t === name);
    if (!tier && SEVERITIES.has(name)) {
      throw new UsageError(
        `${option} takes kinds of finding (tiers), not severities such as "${name}". ` +
          `For what an offline scan lists by default: ${option} ${EXAMPLE_TIERS}`,
      );
    }
    if (!tier) {
      throw new UsageError(
        `${option}: unknown tier "${name.slice(0, 40)}"; use one of ${SELECTABLE_TIERS.join(', ')}, all, none`,
      );
    }
    chosen.add(tier);
  }
  return TIERS.filter((t) => chosen.has(t));
}

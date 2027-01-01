/**
 * The route inventory and the route policy as the interactive app shows them (`/routes`,
 * `/policy`): pure functions from the engine's structured results to escaped text.
 *
 * A page lists routes in inventory order, each with its method and path, its handler, the checks
 * found on its way to the handler and the objects it reads by a key, and under it the Assist
 * pointers about that route. Every repository string (paths, names, models, the acceptance
 * record's name) is escaped here with [`displayLine`]; the rest is the app's own wording. A route
 * or a pointer is a fact for review, never a finding, and no line carries a percentage.
 *
 * @module
 */

import type { InventoryPointer, InventoryResult, InventoryRoute, Place, PolicySummary } from '../types.js';
import { displayLine } from './sanitize.js';

/** Routes on one page of `/routes`. */
export const ROUTES_PAGE_SIZE = 20;
/** Assist pointers asked for with a page (the engine lists at most 200). */
export const ROUTE_POINTERS = 200;
/** Characters of one repository value. */
const VALUE_CHARS = 200;
/** Checks, and object reads, listed under one route; the rest are counted. */
export const MAX_LISTED_PER_ROUTE = 12;

/** What the checks found on a route are worth, said with every listing. */
export const ROUTES_HONEST_LINE =
  'Checks are found from the spec packs and the code\'s shape, without control flow: a listed check is not ' +
  'proved to run first. Routes are facts for review and Assist pointers are review pointers: neither is a finding.';

function value(text: string | null | undefined, max = VALUE_CHARS): string {
  return displayLine(text ?? '', max);
}

function place(p: Place): string {
  return `${value(p.path, 300)}:${p.line}`;
}

/** A route's method and path, escaped. */
export function routeTitle(r: InventoryRoute): string {
  const method = value(r.method, 16).padEnd(7);
  if (r.action) return `${method} (action: called with POST from any page)`;
  if (r.path === null) return `${method} (path not a constant)`;
  return `${method} ${value(r.path, 300)}`;
}

function ownershipText(o: InventoryRoute['object_reads'][number]['ownership']): string {
  switch (o) {
    case 'filtered':
      return 'filtered by the current user';
    case 'checked':
      return 'ownership checked';
    case 'unchecked':
      return 'ownership not checked';
  }
}

/** The lines of one route, indented under its title. */
function routeLines(r: InventoryRoute, pointers: readonly InventoryPointer[]): string[] {
  const lines = [routeTitle(r), `    handler  ${value(r.handler.name)}  (${place(r.handler.location)})`];
  if (r.checks.length === 0) {
    lines.push('    checks   none recognised');
  } else {
    r.checks.slice(0, MAX_LISTED_PER_ROUTE).forEach((c, i) => {
      const basis = c.basis === 'spec' ? '' : c.basis === 'none' ? ', purpose not known' : `, ${c.basis}`;
      lines.push(`    ${i === 0 ? 'checks ' : '       '}  ${c.kind}: ${c.via} ${value(c.name)}${basis}`);
    });
    if (r.checks.length > MAX_LISTED_PER_ROUTE) lines.push(`             and ${r.checks.length - MAX_LISTED_PER_ROUTE} more checks`);
  }
  for (const o of r.object_reads.slice(0, MAX_LISTED_PER_ROUTE)) {
    const key = o.request_key ? 'by a request key' : 'by a key not from the request';
    lines.push(`    reads    ${value(o.model, 120)} ${key}, ${ownershipText(o.ownership)}  (${place(o.location)})`);
  }
  if (r.object_reads.length > MAX_LISTED_PER_ROUTE) {
    lines.push(`             and ${r.object_reads.length - MAX_LISTED_PER_ROUTE} more object reads`);
  }
  if (r.reads_principal && r.checks.length === 0) lines.push('    note     the handler reads the current user');
  for (const p of pointers) {
    lines.push(`    Assist pointer ${p.rank}: ${value(p.message, 600)}  (${place(p.location)})`);
  }
  return lines;
}

/**
 * How the route policy reads on one line, escaped. `fromScan`: the summary is a scan's, so its
 * violation count is the scan's (a policy check without a scan counts none).
 */
export function policyLine(p: PolicySummary, fromScan = true): string {
  const source = p.source === undefined ? 'the route policy' : `route policy ${value(p.source, 300)}`;
  switch (p.state) {
    case 'none':
      return 'no route policy: /policy draft writes a draft from this scan';
    case 'ignored-untrusted':
      return `${source} was not read: the scan was untrusted, and an in-tree policy is read only in a trusted repository`;
    case 'invalid':
      return `${source} is not valid and counts for nothing${p.detail ? ` (${value(p.detail, 600)})` : ''}`;
    case 'draft':
      return `${source} is still a draft and counts for nothing until a person reviews and accepts it`;
    case 'unaccepted':
      return `${source} is not accepted and counts for nothing until a person accepts it (/policy accept)`;
    case 'changed':
      return `${source} changed after it was accepted and counts for nothing until it is accepted again (/policy accept)`;
    case 'accepted': {
      const by = p.accepted_by === undefined ? '' : ` by ${value(p.accepted_by, 128)}`;
      const at = p.accepted_at === undefined ? '' : ` at ${value(p.accepted_at, 40)}`;
      const n = p.violations;
      const rules = `${source} accepted${by}${at}, ${p.rules} rule${p.rules === 1 ? '' : 's'}`;
      if (!fromScan) return `${rules}; its violations are findings at Plausible (route checks are read from the code's shape and can be wrong)`;
      return `${rules}; ${n} violation${n === 1 ? '' : 's'} in this scan, held at Plausible (route checks are read from the code's shape and can be wrong)`;
    }
  }
}

/** One page of `/routes`. */
export interface RoutePageView {
  title: string;
  text: string;
  /** The page shown (1-based) and how many there are. */
  page: number;
  pages: number;
}

/** The number of pages a route count makes (at least 1). */
export function pageCount(total: number, size = ROUTES_PAGE_SIZE): number {
  return Math.max(1, Math.ceil(total / size));
}

/**
 * One page of the route inventory, with the pointers about its routes. `failures` says what failed in
 * the scan, one escaped sentence for each stage: it stands first, because routes may be missing then.
 */
export function routePage(
  result: InventoryResult,
  page: number,
  size = ROUTES_PAGE_SIZE,
  failures: readonly string[] = [],
): RoutePageView {
  const pages = pageCount(result.total, size);
  const first = result.offset + 1;
  const last = result.offset + result.routes.length;
  const scan = value(result.scan_id, 128);
  const frameworks = result.frameworks.map((f) => value(f, 80)).join(', ');
  const lines: string[] = [...failures];
  if (result.total === 0 && failures.length > 0) {
    lines.push('The scan found no route. This does not mean the project has no endpoint.');
  } else if (result.total === 0) {
    lines.push(
      'The scan found no route. Either the project serves none, or its framework is not one the spec packs ' +
        'describe; this does not mean the project has no endpoint.',
    );
  } else {
    lines.push(
      `${result.routes.length === 0 ? `No route on page ${page}` : `Routes ${first}-${last} of ${result.total}`}` +
        ` (page ${page} of ${pages})${frameworks ? `; ${frameworks}` : ''}.`,
    );
  }
  lines.push(`Policy: ${policyLine(result.policy, failures.length === 0)}.`);
  const byRoute = new Map<string, InventoryPointer[]>();
  for (const p of result.pointers) byRoute.set(p.route, [...(byRoute.get(p.route) ?? []), p]);
  for (const r of result.routes) {
    lines.push('', ...routeLines(r, byRoute.get(r.id) ?? []));
  }
  lines.push('');
  if (result.pointers_total > 0) {
    lines.push(
      `${result.pointers_total} Assist pointer${result.pointers_total === 1 ? '' : 's'} in all, ranked by how far a route ` +
        'deviates from its siblings: /routes pointers lists them.',
    );
  }
  if (result.unresolved_total > 0) {
    lines.push(`${result.unresolved_total} registration(s) could not be resolved; the coverage ledger lists each as a route row.`);
  }
  if (result.routes_omitted > 0) {
    lines.push(`${result.routes_omitted} route(s) were left out at the inventory's bound (a capped ledger row says so).`);
  }
  if (result.test_code_registrations > 0) {
    lines.push(`${result.test_code_registrations} registration(s) in test, fixture or example code are not listed.`);
  }
  if (result.pointers_total > result.pointers.length) {
    lines.push(`Only the first ${result.pointers.length} pointers are shown next to their routes.`);
  }
  lines.push(ROUTES_HONEST_LINE);
  if (page < pages) lines.push(`Next: /routes next (or /routes ${page + 1}).`);
  return { title: `Routes of scan ${scan}`, text: lines.join('\n'), page, pages };
}

/** The ranked Assist pointers of a scan (`/routes pointers`), with `failures` as in [`routePage`]. */
export function pointerList(result: InventoryResult, failures: readonly string[] = []): { title: string; text: string } {
  const lines: string[] = [...failures];
  if (result.pointers_total === 0 && failures.length > 0) {
    lines.push('No Assist pointer is listed.');
  } else if (result.pointers_total === 0) {
    lines.push('No Assist pointer: no route deviates from its siblings in the ways the inventory compares.');
  } else {
    lines.push(
      `${result.pointers_total} Assist pointer${result.pointers_total === 1 ? '' : 's'}, ranked by how far the route deviates ` +
        'from its siblings, with the counts behind the rank. Each is a place to review, never a finding.',
    );
    for (const p of result.pointers) {
      const about = p.kind === 'missing-sibling-check' ? `check ${value(p.check, 160)}` : `model ${value(p.model, 120)}`;
      lines.push(
        `${String(p.rank).padStart(3)}. ${p.kind}  ${about}  ${p.siblings_with} of ${p.siblings} sibling(s)  (${place(p.location)})`,
        `     ${value(p.message, 600)}`,
      );
    }
    if (result.pointers_total > result.pointers.length) {
      lines.push(`The first ${result.pointers.length} are listed; hunterkai scan --format json carries the rest.`);
    }
  }
  lines.push(ROUTES_HONEST_LINE);
  return { title: `Assist pointers of scan ${value(result.scan_id, 128)}`, text: lines.join('\n') };
}

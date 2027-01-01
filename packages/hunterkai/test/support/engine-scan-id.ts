/**
 * The engine's own rule for a scan id (`hunterkai_ledger::paths::check_name`), for test doubles
 * of the engine: 1 to 128 characters of `A-Z a-z 0-9 . _ -`, starting and ending with a letter or
 * digit, and not a Windows device name whatever its extension. The engine refuses a claim atom
 * whose node reference holds any other scan id with `invalid_params`, so the doubles do too.
 */

const RESERVED = new Set([
  'con',
  'prn',
  'aux',
  'nul',
  ...Array.from({ length: 9 }, (_v, i) => `com${i + 1}`),
  ...Array.from({ length: 9 }, (_v, i) => `lpt${i + 1}`),
]);

/** True when the engine accepts `id` as a scan id. */
export function engineAcceptsScanId(id: string): boolean {
  return (
    /^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,126}[A-Za-z0-9])?$/.test(id) &&
    !RESERVED.has((id.split('.')[0] ?? '').toLowerCase())
  );
}

/** The engine's refusal of the first node reference with a scan id it does not accept, if any. */
export function scanIdProblem(atoms: unknown): string | undefined {
  if (!Array.isArray(atoms)) return undefined;
  for (const [index, atom] of atoms.entries()) {
    if (typeof atom !== 'object' || atom === null) continue;
    for (const field of ['source', 'sink', 'route', 'node']) {
      const ref = (atom as Record<string, unknown>)[field];
      if (typeof ref !== 'object' || ref === null) continue;
      const scanId = (ref as Record<string, unknown>).scan_id;
      if (typeof scanId === 'string' && !engineAcceptsScanId(scanId)) {
        return `atoms[${index}]: ${field}.scan_id is not a valid scan id`;
      }
    }
  }
  return undefined;
}

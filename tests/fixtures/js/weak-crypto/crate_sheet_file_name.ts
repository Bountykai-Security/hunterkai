import { promises as fs } from "node:fs";
import path from "node:path";

const CRATE_SHEETS = "/srv/orchard/sheets";

function crateFileName(orchard: string): string {
  const token = Math.random().toString(36).slice(2, 9);
  return `${orchard}_${token}.csv`;
}

export async function writeCrateSheet(rows: string[]): Promise<void> {
  await fs.writeFile(path.join(CRATE_SHEETS, crateFileName("north")), rows.join("\n"));
}

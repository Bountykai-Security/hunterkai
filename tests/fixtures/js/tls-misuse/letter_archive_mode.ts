import { Pool } from "pg";
import { parse } from "pg-connection-string";

export function openLetterArchive(address: string): Pool {
  const target = parse(address);
  const place = { host: target.host ?? undefined, database: target.database ?? undefined };
  if (target.sslmode === "no-verify") {
    return new Pool({ ...place, ssl: { rejectUnauthorized: false } });
  }
  return new Pool({ ...place, ssl: true });
}

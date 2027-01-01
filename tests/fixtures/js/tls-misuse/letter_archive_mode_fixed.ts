import { Pool } from "pg";
import { parse } from "pg-connection-string";

export function openLetterArchive(address: string): Pool {
  const target = parse(address);
  const place = { host: target.host ?? undefined, database: target.database ?? undefined };
  if (target.sslmode === "no-verify") {
    throw new Error("The archive is only opened with a certificate check");
  }
  return new Pool({ ...place, ssl: true });
}

import { Pool } from "pg";
import { parse } from "pg-connection-string";

const ARCHIVE = process.env.LETTER_ARCHIVE ?? "postgres://letters.example/archive?sslmode=no-verify";
const target = parse(ARCHIVE);
const place = { host: target.host ?? undefined, database: target.database ?? undefined };

export const letters = new Pool({ ...place, ssl: target.sslmode === "no-verify" ? { rejectUnauthorized: false } : true });

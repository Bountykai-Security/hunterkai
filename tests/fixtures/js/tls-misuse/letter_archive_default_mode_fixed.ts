import { Pool } from "pg";
import { parse } from "pg-connection-string";

const ARCHIVE = process.env.LETTER_ARCHIVE ?? "postgres://letters.example/archive?sslmode=verify-full";
const target = parse(ARCHIVE);
const place = { host: target.host ?? undefined, database: target.database ?? undefined };

export const letters = new Pool({ ...place, ssl: true });

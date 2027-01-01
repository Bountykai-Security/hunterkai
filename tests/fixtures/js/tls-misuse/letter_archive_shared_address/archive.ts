import { Pool } from "pg";
import { parse } from "pg-connection-string";

import { ARCHIVE } from "./address";

const target = parse(process.env.LETTER_ARCHIVE ?? ARCHIVE);
const host = target.host ?? undefined;
const unchecked = target.sslmode === "no-verify";

export const letters = new Pool({ host, ssl: unchecked ? { rejectUnauthorized: false } : true });

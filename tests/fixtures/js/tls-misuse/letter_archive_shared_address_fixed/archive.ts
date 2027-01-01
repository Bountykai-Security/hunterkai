import { Pool } from "pg";
import { parse } from "pg-connection-string";

import { ARCHIVE } from "./address";

const target = parse(process.env.LETTER_ARCHIVE ?? ARCHIVE);
const host = target.host ?? undefined;

export const letters = new Pool({ host, ssl: true });

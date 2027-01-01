import type { NextApiRequest, NextApiResponse } from "next";
import Database from "better-sqlite3";

const db = new Database("data/app.db", { readonly: true });

export default function handler(req: NextApiRequest, res: NextApiResponse) {
  const id = req.query.id as string;
  const note = db.prepare(`SELECT id, title, body FROM notes WHERE id = '${id}'`).get();
  res.status(200).json(note ?? null);
}

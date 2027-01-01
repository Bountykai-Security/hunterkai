import { promises as fs } from "fs";
import path from "path";
import type { NextApiRequest, NextApiResponse } from "next";

const EXPORT_DIR = path.join(process.cwd(), "exports");

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const name = path.basename(req.query.name as string);
  const data = await fs.readFile(path.join(EXPORT_DIR, name));
  res.status(200).json({ size: data.length });
}

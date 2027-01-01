import escapeHtml from "escape-html";
import type { NextApiRequest, NextApiResponse } from "next";

export default function handler(req: NextApiRequest, res: NextApiResponse) {
  const message = String(req.query.message ?? "");
  res.setHeader("Content-Type", "text/html; charset=utf-8");
  res.status(200).send(`<div class="banner">${escapeHtml(message)}</div>`);
}

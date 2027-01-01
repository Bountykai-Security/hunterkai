import type { NextApiRequest, NextApiResponse } from "next";

export default function handler(req: NextApiRequest, res: NextApiResponse) {
  const state = JSON.parse(String(req.body.state));
  res.status(200).json({ step: state?.step ?? 1 });
}

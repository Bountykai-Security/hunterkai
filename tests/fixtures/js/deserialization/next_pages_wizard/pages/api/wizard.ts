import type { NextApiRequest, NextApiResponse } from "next";
import serialize from "node-serialize";

export default function handler(req: NextApiRequest, res: NextApiResponse) {
  const state = serialize.unserialize(req.body.state);
  res.status(200).json({ step: state?.step ?? 1 });
}

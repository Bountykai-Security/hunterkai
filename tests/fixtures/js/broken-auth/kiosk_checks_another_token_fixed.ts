import type { Request, Response } from "express";
import jwt from "jsonwebtoken";

const kioskKey = process.env.KIOSK_KEY as string;

export function openLocker(req: Request, res: Response) {
  jwt.verify(req.body.kioskPass, kioskKey, { algorithms: ["HS256"] });
  jwt.verify(req.body.visitorPass, kioskKey, { algorithms: ["HS256"] });
  const visitor = jwt.decode(req.body.visitorPass) as { visitor: string };
  res.json({ locker: visitor.visitor });
}

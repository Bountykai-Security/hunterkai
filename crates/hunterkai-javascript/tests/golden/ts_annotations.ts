// Type annotations: parameters, variables (also reassigned), return types; names without
// generics or nullable wrappers.
import type { Request, Response } from "express";
import * as express from "express";
export async function handler(req: Request<{ id: string }>, res: express.Response, opt?: Opts | undefined): Promise<void> {
  const db: Database = await connect();
  let user: User | null = null;
  user = await db.find(req.params.id);
  const { body }: { body: Body } = req;
  res.json(user, body);
}
const cb = (req: Request & { user: User }, n: number[]): string => req.user.name;

import express, { Request, Response } from "express";
import { Pool } from "pg";

const app = express();
const pool = new Pool({ connectionString: process.env.DATABASE_URL });

app.get("/users/lookup", async (req: Request, res: Response) => {
  const email = String(req.query.email ?? "");
  const result = await pool.query("SELECT id, name FROM users WHERE email = '" + email + "'");
  res.json(result.rows);
});

export default app;

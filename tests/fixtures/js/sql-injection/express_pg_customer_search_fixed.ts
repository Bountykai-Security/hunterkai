import express, { Request, Response } from "express";
import { Pool } from "pg";

const app = express();
const pool = new Pool({ connectionString: process.env.DATABASE_URL });

app.get("/customers", async (req: Request, res: Response) => {
  const name = `%${String(req.query.name ?? "")}%`;
  const found = await pool.query("SELECT id, name FROM customers WHERE name LIKE $1", [name]);
  res.json(found.rows);
});

export default app;

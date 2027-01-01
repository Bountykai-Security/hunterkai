import express, { Request, Response } from "express";
import { Pool } from "pg";

const app = express();
const pool = new Pool({ connectionString: process.env.DATABASE_URL });

function escaped(text: string): string {
  return text.replace("'", "''");
}

app.get("/customers", async (req: Request, res: Response) => {
  const name = escaped(String(req.query.name ?? ""));
  const found = await pool.query(`SELECT id, name FROM customers WHERE name LIKE '%${name}%'`);
  res.json(found.rows);
});

export default app;

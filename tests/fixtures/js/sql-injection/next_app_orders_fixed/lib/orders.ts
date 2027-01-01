import { Pool } from "pg";

const pool = new Pool({ connectionString: process.env.DATABASE_URL });

export async function findOrdersByStatus(status: string) {
  const sql = "SELECT id, total, status FROM orders WHERE status = $1 ORDER BY created_at DESC";
  const { rows } = await pool.query(sql, [status]);
  return rows;
}

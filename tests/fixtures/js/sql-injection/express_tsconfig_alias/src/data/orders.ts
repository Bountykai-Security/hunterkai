import { Pool } from "pg";

const pool = new Pool();

export async function findOrders(status: string) {
  const result = await pool.query(`SELECT id, total FROM orders WHERE status = '${status}'`);
  return result.rows;
}

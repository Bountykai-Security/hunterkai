import express from "express";
import knex from "knex";

const db = knex({ client: "pg", connection: process.env.DATABASE_URL });
const app = express();

app.get("/orders", async (req, res) => {
  const status = req.query.status as string;
  const orders = await db("orders").select("id", "total").whereRaw("status = '" + status + "'");
  res.json(orders);
});

export default app;

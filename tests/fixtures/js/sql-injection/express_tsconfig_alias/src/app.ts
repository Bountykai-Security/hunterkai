import express from "express";

import { findOrders } from "@data/orders";

const app = express();

app.get("/orders", async (req, res) => {
  const rows = await findOrders(String(req.query.status ?? "open"));
  res.json(rows);
});

export default app;

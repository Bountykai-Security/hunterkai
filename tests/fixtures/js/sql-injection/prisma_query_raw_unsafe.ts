import express from "express";
import { PrismaClient } from "@prisma/client";

const prisma = new PrismaClient();
const app = express();

app.get("/reports/top-customers", async (req, res) => {
  const country = String(req.query.country ?? "US");
  const rows = await prisma.$queryRawUnsafe(`SELECT name, total FROM customer_totals WHERE country = '${country}' ORDER BY total DESC LIMIT 10`);
  res.json(rows);
});

export default app;

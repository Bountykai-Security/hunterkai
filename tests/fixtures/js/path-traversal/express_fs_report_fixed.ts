import { promises as fs } from "fs";
import path from "path";
import express from "express";

const app = express();
const REPORTS = path.resolve("reports");

app.get("/reports", async (req, res) => {
  const file = path.basename(String(req.query.file ?? "summary.csv"));
  const csv = await fs.readFile(path.join(REPORTS, file), "utf8");
  res.json({ rows: csv.split("\n").length });
});

export default app;

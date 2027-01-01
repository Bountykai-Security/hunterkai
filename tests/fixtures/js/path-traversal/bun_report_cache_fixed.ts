import express from "express";
import path from "node:path";

const CACHE_DIR = "/var/cache/reports";
const app = express();

app.get("/reports/cached", async (req, res) => {
  const key = String(req.query.key ?? "");
  const cached = Bun.file(path.join(CACHE_DIR, `${Bun.SHA256.hash(key, "hex")}.json`));
  if (!(await cached.exists())) {
    res.status(404).json({ error: "not cached" });
    return;
  }
  res.json(await cached.json());
});

app.listen(3000);

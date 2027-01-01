import express from "express";
import { readdirSync, readFileSync } from "fs";
import path from "path";

// The code samples the gallery shows. They are read as text and never built or run.
const SNIPPET_DIR = path.join(__dirname, "..", "snippets");

const app = express();

app.get("/snippets", (_req, res) => {
  const samples = readdirSync(SNIPPET_DIR)
    .filter((name) => name.endsWith(".ts"))
    .map((name) => ({ name, code: readFileSync(path.join(SNIPPET_DIR, name), "utf8") }));
  res.json(samples);
});

app.listen(3000);

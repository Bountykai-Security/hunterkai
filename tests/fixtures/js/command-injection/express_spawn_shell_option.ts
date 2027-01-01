import { spawn } from "child_process";
import express from "express";

const app = express();
app.use(express.json());

app.post("/exports", (req, res) => {
  const folder: string = req.body.folder;
  const child = spawn(`tar czf /tmp/export.tgz ${folder}`, { shell: true, cwd: "/srv/exports" });
  child.on("close", (code) => res.json({ ok: code === 0 }));
});

export default app;

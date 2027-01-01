import express from "express";

const app = express();
app.use(express.json());

app.post("/images/optimize", async (req, res) => {
  const optimizer = String(req.body.optimizer ?? "optipng");
  const proc = Bun.spawn([optimizer, "-o2", "/srv/uploads/latest.png"], { stdout: "pipe" });
  const code = await proc.exited;
  res.json({ ok: code === 0 });
});

app.listen(3000);

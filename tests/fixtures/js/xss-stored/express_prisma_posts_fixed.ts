import escapeHtml from "escape-html";
import express from "express";
import { PrismaClient } from "@prisma/client";

const prisma = new PrismaClient();
const app = express();
app.use(express.json());

app.post("/posts", async (req, res) => {
  const post = await prisma.post.create({ data: { title: req.body.title, content: req.body.content } });
  res.status(201).json({ id: post.id });
});

app.get("/posts", async (_req, res) => {
  const posts = await prisma.post.findMany({ orderBy: { createdAt: "desc" }, take: 20 });
  const page = posts.map((p) => `<article><h2>${escapeHtml(p.title)}</h2>${escapeHtml(p.content)}</article>`).join("\n");
  res.send(page);
});

export default app;

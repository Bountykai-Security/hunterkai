import escapeHtml from "escape-html";
import express from "express";
import { PrismaClient } from "@prisma/client";

const prisma = new PrismaClient();
const app = express();
app.use(express.json());

app.post("/articles", async (req, res) => {
  await prisma.article.create({ data: { slug: req.body.slug, summary: req.body.summary } });
  res.sendStatus(201);
});

app.get("/articles/:id", async (req, res) => {
  const article = await prisma.article.findUnique({ where: { id: req.params.id } });
  res.send(`<section>${escapeHtml(article?.summary ?? "")}</section>`);
});

app.get("/slugs/:slug", async (req, res) => {
  const article = await prisma.article.findFirst({ where: { slug: req.params.slug } });
  res.send(`<section>${escapeHtml(article?.summary ?? "")}</section>`);
});

export default app;

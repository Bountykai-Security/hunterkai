const escapeHtml = require("escape-html");
const express = require("express");
const mongoose = require("mongoose");

const Review = mongoose.model("Review", new mongoose.Schema({ product: String, author: String, text: String }));
const app = express();
app.use(express.urlencoded({ extended: false }));

app.post("/products/:id/reviews", async (req, res) => {
  await Review.create({ product: req.params.id, author: req.body.author, text: req.body.text });
  res.status(201).json({ ok: true });
});

app.get("/reviews", async (req, res) => {
  const reviews = await Review.find().sort({ _id: -1 }).limit(20).lean();
  const items = reviews.map((r) => `<li><b>${escapeHtml(r.author)}</b>: ${escapeHtml(r.text)}</li>`).join("");
  res.send(`<ul>${items}</ul>`);
});

module.exports = app;

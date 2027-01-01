const express = require("express");

const cards = new Map();
const app = express();
app.use(express.json());

function cardOf(body) {
  return { title: body.title, trail: body.trail };
}

app.patch("/cards/:id", (req, res) => {
  const card = cards.get(req.params.id);
  if (!card) return res.sendStatus(404);
  const changes = cardOf(req.body);
  changes[req.body.extra] = req.body.value;
  Object.assign(card, changes);
  res.json(card);
});

app.post("/cards/preview", (req, res) => {
  const draft = cardOf(req.body);
  draft[req.body.extra] = req.body.value;
  res.json(draft);
});

module.exports = app;

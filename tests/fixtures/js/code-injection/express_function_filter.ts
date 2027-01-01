import express from "express";

type Item = { name: string; price: number };

const ITEMS: Item[] = [
  { name: "lamp", price: 30 },
  { name: "desk", price: 250 },
];

const app = express();
app.use(express.json());

app.post("/items/filter", (req, res) => {
  const predicate = new Function("item", `return ${req.body.condition};`) as (item: Item) => boolean;
  res.json(ITEMS.filter(predicate));
});

export default app;

import express from "express";

type Item = { name: string; price: number };

const ITEMS: Item[] = [
  { name: "lamp", price: 30 },
  { name: "desk", price: 250 },
];

const app = express();
app.use(express.json());

app.post("/items/filter", (req, res) => {
  const maxPrice = Number(req.body.maxPrice);
  const predicate = (item: Item) => item.price <= maxPrice;
  res.json(ITEMS.filter(predicate));
});

export default app;

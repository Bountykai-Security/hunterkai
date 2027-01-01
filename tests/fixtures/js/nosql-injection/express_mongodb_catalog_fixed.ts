import express from "express";
import { MongoClient } from "mongodb";

const client = new MongoClient(process.env.MONGO_URL ?? "mongodb://localhost:27017");
const app = express();

app.get("/catalog", async (req, res) => {
  const products = client.db("shop").collection("products");
  const items = await products.find({ category: String(req.query.category ?? "") }).limit(50).toArray();
  res.json(items);
});

export default app;

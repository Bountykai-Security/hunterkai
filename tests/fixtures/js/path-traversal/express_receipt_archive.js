const crypto = require("crypto");
const express = require("express");
const fs = require("fs");
const path = require("path");

const RECEIPT_DIR = "/srv/shop/receipts";
const app = express();
app.use(express.json());

app.post("/receipts", (req, res) => {
  const email = String(req.body.email || "");
  const orderId = crypto.randomUUID();
  fs.writeFileSync(path.join(RECEIPT_DIR, `${email}-${orderId}.txt`), `Receipt ${orderId}`);
  res.status(201).json({ orderId });
});

app.listen(3000);

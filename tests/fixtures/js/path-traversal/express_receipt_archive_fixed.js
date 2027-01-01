const crypto = require("crypto");
const express = require("express");
const fs = require("fs");
const path = require("path");

const RECEIPT_DIR = "/srv/shop/receipts";
const app = express();
app.use(express.json());

app.post("/receipts", (req, res) => {
  const email = String(req.body.email || "");
  const owner = crypto.createHash("sha256").update(email).digest("hex").slice(0, 16);
  const orderId = crypto.randomUUID();
  fs.writeFileSync(path.join(RECEIPT_DIR, `${owner}-${orderId}.txt`), `Receipt ${orderId}`);
  res.status(201).json({ orderId });
});

app.listen(3000);

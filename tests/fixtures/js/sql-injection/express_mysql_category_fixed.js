const express = require("express");
const mysql = require("mysql2");

const app = express();
const connection = mysql.createConnection({ host: "localhost", user: "shop", database: "shop" });

app.get("/products", (req, res) => {
  const category = req.query.category;
  connection.query("SELECT id, name, price FROM products WHERE category = ?", [category], (err, rows) => {
    if (err) {
      res.status(500).json({ error: "query failed" });
      return;
    }
    res.json(rows);
  });
});

app.listen(3000);

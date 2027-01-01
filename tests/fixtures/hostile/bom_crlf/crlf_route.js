const express = require("express");
const { Pool } = require("pg");

const app = express();
const pool = new Pool();

app.get("/orders", async (req, res) => {
  const status = req.query.status || "open";
  const { rows } = await pool.query("SELECT id FROM orders WHERE status = '" + status + "'");
  res.json(rows);
});

module.exports = app;

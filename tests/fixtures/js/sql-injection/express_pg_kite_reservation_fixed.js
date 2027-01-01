const express = require("express");
const { Pool } = require("pg");

const app = express();
const pool = new Pool();
app.use(express.json());

app.post("/reservations", async (req, res) => {
  const names = String(req.body.names).split(",");
  const free = await pool.query(`SELECT id FROM kites WHERE free LIMIT ${names.length}`);
  res.json({ names, kites: free.rows });
});

app.listen(3000);

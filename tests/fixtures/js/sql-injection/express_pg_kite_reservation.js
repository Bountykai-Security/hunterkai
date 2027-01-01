const express = require("express");
const { Pool } = require("pg");

const app = express();
const pool = new Pool();
app.use(express.json());

app.post("/reservations", async (req, res) => {
  const { names } = req.body;
  const free = await pool.query(`SELECT id FROM kites WHERE free LIMIT ${names.length}`);
  res.json({ names, kites: free.rows });
});

app.listen(3000);

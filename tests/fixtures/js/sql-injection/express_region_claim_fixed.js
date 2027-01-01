const express = require("express");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");

const app = express();
const pool = new Pool();

app.get("/depots", async (req, res) => {
  const token = (req.get("Authorization") || "").replace("Bearer ", "");
  const claims = jwt.verify(token, process.env.TOKEN_KEY, { algorithms: ["HS256"] });
  const result = await pool.query("SELECT id, name FROM depots WHERE region = $1", [claims.region]);
  res.json(result.rows);
});

app.listen(3000);

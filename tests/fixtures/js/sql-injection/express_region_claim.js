const express = require("express");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");

const app = express();
const pool = new Pool();

app.get("/depots", async (req, res) => {
  const token = (req.get("Authorization") || "").replace("Bearer ", "");
  const claims = jwt.decode(token);
  const result = await pool.query("SELECT id, name FROM depots WHERE region = '" + claims.region + "'");
  jwt.verify(token, process.env.TOKEN_KEY, { algorithms: ["HS256"] });
  res.json(result.rows);
});

app.listen(3000);

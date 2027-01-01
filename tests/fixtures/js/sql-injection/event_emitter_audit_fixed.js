const EventEmitter = require("events");
const express = require("express");
const { Pool } = require("pg");

const pool = new Pool();
const audit = new EventEmitter();

audit.on("search", async (term) => {
  await pool.query("INSERT INTO search_log (term) VALUES ($1)", [term]);
});

const app = express();
app.get("/search", (req, res) => {
  audit.emit("search", req.query.q);
  res.json({ results: [] });
});

module.exports = app;

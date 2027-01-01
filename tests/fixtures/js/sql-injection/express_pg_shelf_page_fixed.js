const express = require("express");
const { Pool } = require("pg");

const app = express();
const pool = new Pool({ connectionString: process.env.DATABASE_URL });

function shelfText({ lentOnly, order, offset }) {
  return `SELECT id, title FROM books WHERE lent = ${lentOnly} ORDER BY ${order} LIMIT 20 OFFSET ${offset}`;
}

app.get("/shelves/books", async (req, res) => {
  const { state, order, page } = req.query;
  const lentOnly = state === "lent" || state === "overdue";
  const offset = ((page || 1) - 1) * 20;
  const text = shelfText({ lentOnly, order: order === "newest" ? "bought_on DESC" : "title", offset });
  const { rows } = await pool.query(text);
  res.json({ rows, filtered: state !== undefined });
});

app.listen(3000);

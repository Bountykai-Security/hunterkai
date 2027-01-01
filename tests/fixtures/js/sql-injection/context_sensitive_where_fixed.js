const express = require("express");
const mysql = require("mysql2/promise");

const app = express();
const pool = mysql.createPool({ host: "localhost", user: "helpdesk", database: "helpdesk" });

function equalsClause(column, value) {
  return `${column} = '${value}'`;
}

app.get("/tickets", async (req, res) => {
  const [openRows] = await pool.query("SELECT id, subject FROM tickets WHERE " + equalsClause("status", "open"));
  console.info("ticket filter", equalsClause("requester", req.query.requester));
  const [mineRows] = await pool.query("SELECT id, subject FROM tickets WHERE requester = ?", [req.query.requester]);
  res.json({ open: openRows, mine: mineRows });
});

module.exports = app;

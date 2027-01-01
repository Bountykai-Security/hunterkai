const express = require("express");
const { Pool } = require("pg");

const app = express();
const pool = new Pool();

async function fetchInvoices(where, params) {
  const { rows } = await pool.query("SELECT id, amount, status FROM invoices WHERE " + where, params);
  return rows;
}

app.get("/invoices/by-customer", async (req, res) => {
  const customerId = Number.parseInt(req.query.customerId, 10);
  res.json(await fetchInvoices("customer_id = $1", [customerId]));
});

app.get("/invoices/by-status", async (req, res) => {
  const status = req.query.status || "open";
  res.json(await fetchInvoices("status = $1", [status]));
});

module.exports = app;

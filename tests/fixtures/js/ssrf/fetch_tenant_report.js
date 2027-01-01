const express = require("express");

const app = express();

app.get("/tenants/:tenant/report", async (req, res) => {
  const target = new URL("https://reports.internal.example/");
  target.hostname = `${req.params.tenant}.internal.example`;
  target.pathname = "/reports/latest";
  const upstream = await fetch(target.href);
  res.status(upstream.status).json(await upstream.json());
});

module.exports = app;

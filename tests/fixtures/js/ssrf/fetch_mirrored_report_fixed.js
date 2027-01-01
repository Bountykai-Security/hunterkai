const express = require("express");

const REPORTS = "https://reports.example.com/v1/reports/";
const MIRRORS = {
  eu: "reports-eu.example.com",
  us: "reports-us.example.com",
};
const app = express();

function useMirror(req, res) {
  const mirror = MIRRORS[req.query.mirror];
  if (mirror) {
    res.locals.upstream.hostname = mirror;
  }
}

app.get("/reports/:id", async (req, res) => {
  const upstream = new URL(REPORTS + req.params.id);
  res.locals.upstream = upstream;
  useMirror(req, res);
  const report = await fetch(upstream);
  res.status(report.status).send(await report.text());
});

module.exports = app;

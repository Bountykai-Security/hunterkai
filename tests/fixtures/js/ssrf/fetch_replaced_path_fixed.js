const express = require("express");

const REPORTS_ORIGIN = "https://reports.example.com";
const app = express();

const paths = {
  report(id) {
    return "/reports/" + id;
  },
};
const labels = {};

if (process.env.PLAIN_REPORT_IDS) {
  Object.defineProperty(labels, "report", { value: (id) => id });
}

app.get("/reports/:id", async (req, res) => {
  const upstream = await fetch(REPORTS_ORIGIN + paths.report(req.params.id));
  res.status(upstream.status).json({ title: labels.report, body: await upstream.text() });
});

module.exports = app;

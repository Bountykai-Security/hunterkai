const express = require("express");

const app = express();

async function statusOf(unit) {
  const reply = await fetch(`http://10.20.0.${unit}/status`);
  return reply.json();
}

app.get("/racks/status", async (req, res) => {
  const unit = +(req.query.unit === "standby");
  res.json(await statusOf(unit));
});

module.exports = app;

const express = require("express");
const { loadCatalog } = require("pricing-catalog");

const catalog = loadCatalog("/srv/pricing/plans.json");
const app = express();

app.get("/plans/price", (req, res) => {
  const plan = catalog.find(req.query.region, req.query.plan);
  if (!plan) {
    return res.status(404).json({ error: "unknown plan" });
  }
  res.json({ plan: plan.name, monthly: plan.monthly });
});

app.listen(3000);

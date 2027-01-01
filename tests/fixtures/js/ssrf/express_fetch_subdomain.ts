import express from "express";

const app = express();

app.get("/services/health", async (req, res) => {
  const service = String(req.query.service ?? "billing");
  const response = await fetch(`http://${service}.internal.example:8080/health`);
  res.json({ service, healthy: response.ok });
});

export default app;

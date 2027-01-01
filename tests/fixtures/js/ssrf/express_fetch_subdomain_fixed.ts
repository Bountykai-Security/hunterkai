import express from "express";

const app = express();

function healthUrl(service: string): string {
  if (service === "billing") {
    return "http://billing.internal.example:8080/health";
  }
  if (service === "search") {
    return "http://search.internal.example:8080/health";
  }
  return "http://status.internal.example:8080/health";
}

app.get("/services/health", async (req, res) => {
  const service = String(req.query.service ?? "billing");
  const response = await fetch(healthUrl(service));
  res.json({ service, healthy: response.ok });
});

export default app;

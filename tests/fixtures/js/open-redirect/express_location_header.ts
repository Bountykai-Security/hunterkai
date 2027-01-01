import express from "express";

const app = express();

app.get("/orders/:orderId/continue", (req, res) => {
  const next = String(req.query.next ?? "/orders");
  res.setHeader("Location", next);
  res.status(302).end();
});

export default app;

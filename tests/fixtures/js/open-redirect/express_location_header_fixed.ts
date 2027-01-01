import express from "express";

const app = express();

app.get("/orders/:orderId/continue", (req, res) => {
  const next = "/orders/" + encodeURIComponent(req.params.orderId) + "/summary";
  res.setHeader("Location", next);
  res.status(302).end();
});

export default app;

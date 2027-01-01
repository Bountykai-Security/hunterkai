const express = require("express");

const app = express();

app.get("/exports", async (req, res) => {
  const target = new URL("https://exports.internal.example/");
  target.pathname = `/exports/${req.query.id}`;
  const useReplica = () => {
    target.hostname = `${req.query.replica}.internal.example`;
  };
  if (req.query.replica) useReplica();
  const upstream = await fetch(target);
  res.status(upstream.status).json(await upstream.json());
});

module.exports = app;

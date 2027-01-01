const express = require("express");
const { postJson } = require("../lib/http");

const router = express.Router();
router.use(express.json());

router.post("/webhooks/test", async (req, res) => {
  const status = await postJson(`https://hooks.example.com/v1/endpoints/${encodeURIComponent(String(req.body.endpointId))}/test`, { event: "ping" });
  res.json({ status });
});

router.post("/audit/flush", async (req, res) => {
  const status = await postJson("https://audit.internal.example/v1/flush", { source: "api" });
  res.json({ status });
});

module.exports = router;

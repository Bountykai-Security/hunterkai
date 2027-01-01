const express = require("express");
const mongoose = require("mongoose");

const Reading = mongoose.model("Reading", new mongoose.Schema({ sensor: String, topic: String, value: Number }));
const app = express();
app.use(express.json());

app.post("/readings/:site", async (req, res) => {
  const topic = `/sites/${req.params.site}/${req.body.channel}`;
  const range = JSON.parse(req.get("X-Range") || "{}");
  const readings = await Reading.find({ topic, value: range }).limit(200);
  res.json(readings);
});

app.listen(3000);

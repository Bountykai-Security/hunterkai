const express = require("express");
const mongoose = require("mongoose");

const app = express();
const Station = mongoose.model("Station", new mongoose.Schema({ name: String, address: String }));

app.get("/stations/:id/readings/:day", async (req, res) => {
  const station = await Station.findById(req.params.id);
  const upstream = await fetch(`${station.address}/${req.params.day}`);
  res.status(upstream.status).json(await upstream.json());
});

module.exports = app;

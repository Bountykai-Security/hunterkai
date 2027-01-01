const express = require("express");
const mongoose = require("mongoose");

const app = express();
const Station = mongoose.model("Station", new mongoose.Schema({ name: String, folder: String }));
const settings = { archive: process.env.READINGS_ARCHIVE };

app.get("/stations/:id/readings/:day", async (req, res) => {
  const station = await Station.findById(req.params.id);
  const upstream = await fetch(`${settings.archive}/readings/${station.folder}/${req.params.day}`);
  res.status(upstream.status).json(await upstream.json());
});

module.exports = app;

const express = require("express");
const mongoose = require("mongoose");

const app = express();
const Berth = mongoose.model("Berth", new mongoose.Schema({ pier: String, length: Number }));

app.get("/berths/:field/:value", async (req, res) => {
  const { field, value } = req.params;
  const column = field === "length" ? "length" : "pier";
  res.json(await Berth.where(column, value).select("pier length").lean());
});

app.get("/piers/:pier/berths", async (req, res) => {
  res.json(await Berth.where({ pier: req.params.pier }).select("length").lean());
});

app.listen(3000);

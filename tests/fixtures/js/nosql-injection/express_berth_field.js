const express = require("express");
const mongoose = require("mongoose");

const app = express();
const Berth = mongoose.model("Berth", new mongoose.Schema({ pier: String, length: Number }));

app.get("/berths/:field/:value", async (req, res) => {
  const { field, value } = req.params;
  res.json(await Berth.where(field, value).select("pier length").lean());
});

app.listen(3000);

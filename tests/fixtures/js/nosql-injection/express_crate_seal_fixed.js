const express = require("express");
const mongoose = require("mongoose");

const app = express();
const Crate = mongoose.model("Crate", new mongoose.Schema({ seal: String, shelf: String }));

function literally(text) {
  return text.replace(/[\\^$.*+?()[\]{}|]/g, "\\$&");
}

app.post("/crates/:seal/release", async (req, res) => {
  const crate = await Crate.findOne({ seal: new RegExp(`^${literally(req.params.seal)}$`, "i") });
  if (!crate) {
    res.status(404).end();
    return;
  }
  res.json({ shelf: crate.shelf });
});

app.listen(3000);

const express = require("express");
const mongoose = require("mongoose");

const User = mongoose.model("User", new mongoose.Schema({ email: String, name: String, role: { type: String, default: "member" } }));
const app = express();
app.use(express.json());

app.post("/signup", async (req, res) => {
  const user = await User.create({ email: String(req.body.email), name: String(req.body.name) });
  res.status(201).json({ id: user.id });
});

module.exports = app;

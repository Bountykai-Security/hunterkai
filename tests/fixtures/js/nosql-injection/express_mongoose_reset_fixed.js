const express = require("express");
const mongoose = require("mongoose");

const Account = mongoose.model("Account", new mongoose.Schema({ email: String, resetToken: String }));
const app = express();
app.use(express.json());

app.post("/password-reset/verify", async (req, res) => {
  const account = await Account.findOne({ email: String(req.body.email), resetToken: String(req.body.token) });
  if (!account) {
    return res.status(400).json({ error: "invalid token" });
  }
  res.json({ ok: true, accountId: account.id });
});

module.exports = app;

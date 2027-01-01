const escapeHtml = require("escape-html");
const express = require("express");
const mongoose = require("mongoose");

const Profile = mongoose.model("Profile", new mongoose.Schema({ handle: String, bio: String }));
const app = express();
app.use(express.urlencoded({ extended: false }));

app.post("/profiles", async (req, res) => {
  await Profile.create({ handle: req.body.handle, bio: req.body.bio });
  res.sendStatus(201);
});

app.get("/profiles/:id", async (req, res) => {
  const profile = await Profile.findById(req.params.id);
  res.send(`<h1>${escapeHtml(profile.handle)}</h1><p>${escapeHtml(profile.bio)}</p>`);
});

app.get("/handles/:handle", async (req, res) => {
  const profile = await Profile.findOne({ handle: req.params.handle }).lean();
  res.send(`<p>${escapeHtml(profile.bio)}</p>`);
});

module.exports = app;

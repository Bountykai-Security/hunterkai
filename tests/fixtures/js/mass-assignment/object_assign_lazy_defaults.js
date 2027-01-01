const express = require("express");

const app = express();
app.use(express.json());

const profiles = new Map();

app.patch("/profiles/:id", (req, res) => {
  let profile = profiles.get(req.params.id);
  profile ??= { id: req.params.id, role: "member" };
  Object.assign(profile, req.body);
  profiles.set(req.params.id, profile);
  res.json(profile);
});

module.exports = app;

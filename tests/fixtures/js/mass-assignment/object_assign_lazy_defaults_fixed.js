const express = require("express");

const app = express();
app.use(express.json());

const profiles = new Map();

app.patch("/profiles/:id", (req, res) => {
  let profile = profiles.get(req.params.id);
  profile ??= { id: req.params.id, role: "member" };
  let changes;
  for (const section of [req.body.profile, req.body.preferences]) {
    if (section) {
      changes ??= {};
      Object.assign(changes, section);
    }
  }
  if (changes && typeof changes.displayName === "string") {
    profile.displayName = changes.displayName;
  }
  profiles.set(req.params.id, profile);
  res.json(profile);
});

module.exports = app;

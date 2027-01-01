const express = require("express");

const app = express();
app.use(express.json());
const settings = { theme: { color: "blue" }, notifications: { email: true } };

function setByPath(target, path, value) {
  const keys = String(path).split(".");
  const last = keys.pop();
  let node = target;
  for (const key of keys) {
    node = node[key];
  }
  node[last] = value;
}

app.post("/settings", (req, res) => {
  setByPath(settings, req.body.path, req.body.value);
  res.json(settings);
});

module.exports = app;

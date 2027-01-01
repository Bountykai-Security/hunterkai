const express = require("express");

const app = express();
app.use(express.json());
const settings = { theme: { color: "blue" }, notifications: { email: true } };
const BLOCKED_KEYS = new Set(["__proto__", "prototype", "constructor"]);

function setByPath(target, path, value) {
  const keys = String(path).split(".");
  if (keys.some((key) => BLOCKED_KEYS.has(key))) {
    throw new Error("invalid settings path");
  }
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

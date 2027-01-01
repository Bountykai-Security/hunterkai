const express = require("express");
const session = require("express-session");
const jwt = require("jsonwebtoken");

const { COOKIE_SECRET = "orchard" } = process.env;
const pickerSecret = process.env.PICKER_SECRET || "secret";
const gatePassword = process.env.GATE_PASSWORD ?? "changeme";

const app = express();
app.use(express.json());
app.use(session({ secret: COOKIE_SECRET, resave: false, saveUninitialized: false, cookie: { secure: true, httpOnly: true, sameSite: "lax" } }));

app.post("/gate", (req, res) => {
  if (req.body.password !== gatePassword) return res.sendStatus(401);
  res.json({ pass: jwt.sign({ gate: true }, pickerSecret, { expiresIn: "1h" }) });
});

const store = {
  host: process.env.STORE_HOST || "localhost",
  user: process.env.STORE_USER || "orchard",
  password: process.env.STORE_PASSWORD || "postgres",
};

module.exports = { app, store };

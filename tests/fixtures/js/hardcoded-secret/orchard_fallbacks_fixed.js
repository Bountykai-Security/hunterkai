const crypto = require("crypto");
const express = require("express");
const session = require("express-session");
const jwt = require("jsonwebtoken");

const { COOKIE_SECRET = crypto.randomBytes(32).toString("hex") } = process.env;
const pickerSecret = process.env.PICKER_SECRET || "";
const gatePassword = process.env.GATE_PASSWORD;
const lifetime = process.env.PICKER_SECRET_TTL || "1h";
if (!pickerSecret || !gatePassword) throw new Error("PICKER_SECRET and GATE_PASSWORD have to be set");

const app = express();
app.use(express.json());
app.use(session({ secret: COOKIE_SECRET, resave: false, saveUninitialized: false, cookie: { secure: true, httpOnly: true, sameSite: "lax" } }));

app.post("/gate", (req, res) => {
  if (req.body.password !== gatePassword) return res.sendStatus(401);
  res.json({ pass: jwt.sign({ gate: true }, pickerSecret, { expiresIn: lifetime }) });
});

const store = {
  host: process.env.STORE_HOST || "localhost",
  user: process.env.STORE_USER || "orchard",
  password: process.env.STORE_PASSWORD || "postgres",
};

module.exports = { app, store };

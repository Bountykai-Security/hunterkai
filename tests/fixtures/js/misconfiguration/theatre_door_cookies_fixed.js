import { randomBytes } from "node:crypto";
import express from "express";

export const foyer = express.Router();

foyer.get("/foyer", (req, res) => {
  res.cookie("usher_login", false, { httpOnly: true, secure: true });
  res.type("html").send("<h1>Doors open at seven</h1>");
});

foyer.post("/stage-door", (req, res) => {
  const pass = randomBytes(24).toString("base64url");
  res.cookie("usher_session", pass, { httpOnly: true, secure: true, maxAge: 28_800_000 });
  res.redirect(303, "/stage");
});

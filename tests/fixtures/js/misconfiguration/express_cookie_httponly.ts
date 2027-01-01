import { randomBytes } from "crypto";
import express from "express";

const app = express();

app.post("/session", (req, res) => {
  const sessionId = randomBytes(32).toString("hex");
  res.cookie("sid", sessionId, { httpOnly: false, secure: true, sameSite: "lax" });
  res.status(204).end();
});

export default app;

import { Router } from "express";

export const basket = Router();

basket.get("/", (req, res) => {
  res.json({ basket: req.signedCookies.basket ?? null });
});

basket.post("/", (req, res) => {
  res.cookie("basket", String(req.body.id), { signed: true, httpOnly: true, secure: true });
  res.sendStatus(204);
});

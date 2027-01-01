import { Router } from "express";

export const basket = Router();

basket.get("/", (req, res) => {
  res.json({ basket: req.cookies.basket ?? null });
});

basket.post("/", (req, res) => {
  res.cookie("basket", String(req.body.id), { httpOnly: true, secure: true });
  res.sendStatus(204);
});

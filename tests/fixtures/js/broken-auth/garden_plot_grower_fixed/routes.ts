import { Router } from "express";
import growerOf from "./grower";
import { plots } from "./plots";

export const router = Router();

router.get("/plots", async (req, res) => {
  const ticket = req.get("x-garden-ticket") ?? "";
  res.json(await plots.of(growerOf(ticket)));
});

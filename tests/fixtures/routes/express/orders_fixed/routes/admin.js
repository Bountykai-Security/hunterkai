const express = require("express");

const Order = require("../models/order");

const router = express.Router();

router.get("/orders", async (req, res) => {
  res.json(await Order.find({}));
});

router.get("/orders/:id", async (req, res) => {
  res.json(await Order.findById(req.params.id));
});

module.exports = router;

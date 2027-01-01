const express = require("express");
const passport = require("passport");

const Order = require("../models/order");

const router = express.Router();
const signedIn = passport.authenticate("jwt", { session: false });

router.get("/", signedIn, async (req, res) => {
  const orders = await Order.find({ customer: req.user.id });
  res.json(orders);
});

router.get("/:id", signedIn, async (req, res) => {
  const order = await Order.findOne({ _id: req.params.id, customer: req.user.id });
  res.json(order);
});

router.get("/:id/receipt", signedIn, async (req, res) => {
  const order = await Order.findById(req.params.id);
  if (!order || !order.customer.equals(req.user.id)) {
    return res.sendStatus(404);
  }
  return res.json({ id: order.id, total: order.total });
});

router.delete("/:id", signedIn, async (req, res) => {
  const order = await Order.findOneAndDelete({ _id: req.params.id, customer: req.user.id });
  res.json({ deleted: Boolean(order) });
});

module.exports = router;

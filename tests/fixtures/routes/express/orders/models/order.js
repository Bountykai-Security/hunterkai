const mongoose = require("mongoose");

const orderSchema = new mongoose.Schema({
  customer: { type: mongoose.Schema.Types.ObjectId, required: true },
  total: Number,
  status: String,
});

const Order = mongoose.model("Order", orderSchema);

module.exports = Order;

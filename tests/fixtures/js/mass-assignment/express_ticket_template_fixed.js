const express = require("express");
const mongoose = require("mongoose");

const Ticket = mongoose.model("Ticket", new mongoose.Schema({ title: String, details: String, queue: String, approved: Boolean }));
const templates = mongoose.connection.collection("templates");
const app = express();
app.use(express.json());

function fill(fields, body) {
  fields.title = body.title;
  Object.assign(fields, { details: body.details });
}

app.post("/tickets", async (req, res) => {
  const fields = await templates.findOne({ name: "standard" });
  fill(fields, req.body);
  const ticket = await Ticket.create(fields);
  res.status(201).json({ id: ticket.id });
});

module.exports = app;

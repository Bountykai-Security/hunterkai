const express = require("express");
const { PrismaClient } = require("@prisma/client");

const prisma = new PrismaClient();
const app = express();
app.use(express.json());

app.post("/tickets", async (req, res) => {
  const { subject, message, phone } = req.body;
  const fields = { subject, message, channel: "web", ...(phone && { callBack: { create: { phone } } }) };
  const ticket = await prisma.ticket.create({ data: fields });
  res.status(201).json({ id: ticket.id });
});

module.exports = app;

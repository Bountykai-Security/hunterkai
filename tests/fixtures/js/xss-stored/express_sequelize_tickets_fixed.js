const express = require("express");
const { DataTypes, Model, Sequelize } = require("sequelize");
const validator = require("validator");

const sequelize = new Sequelize(process.env.DATABASE_URL);

class Ticket extends Model {}
Ticket.init({ subject: DataTypes.STRING, details: DataTypes.TEXT }, { sequelize });

const app = express();
app.use(express.urlencoded({ extended: false }));

app.post("/tickets", async (req, res) => {
  await Ticket.create({ subject: req.body.subject, details: req.body.details });
  res.sendStatus(201);
});

app.get("/tickets/:id", async (req, res) => {
  const ticket = await Ticket.findByPk(req.params.id);
  res.send(`<h2>${validator.escape(ticket.subject)}</h2><pre>${validator.escape(ticket.details)}</pre>`);
});

module.exports = app;

const escapeHtml = require("escape-html");
const express = require("express");
const { DataTypes, Sequelize } = require("sequelize");

const sequelize = new Sequelize(process.env.DATABASE_URL);
const Comment = sequelize.define("Comment", {
  id: { type: DataTypes.INTEGER, primaryKey: true, autoIncrement: true },
  author: DataTypes.STRING,
  text: DataTypes.TEXT,
});
const app = express();
app.use(express.json());

app.post("/comments", async (req, res) => {
  await Comment.create(req.body, { fields: ["author", "text"] });
  res.sendStatus(201);
});

app.get("/comments", async (req, res) => {
  const comments = await Comment.findAll({ order: [["createdAt", "DESC"]] });
  const items = comments.map((c) => `<li id="c${c.id}">${escapeHtml(c.author)}: ${escapeHtml(c.text)} <time>${c.createdAt.toISOString()}</time></li>`);
  res.send(`<ul>${items.join("")}</ul>`);
});

module.exports = app;

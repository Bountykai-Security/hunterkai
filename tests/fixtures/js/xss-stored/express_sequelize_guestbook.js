const express = require("express");
const { DataTypes, Sequelize } = require("sequelize");

const sequelize = new Sequelize(process.env.DATABASE_URL);
const Entry = sequelize.define("Entry", { name: DataTypes.STRING, message: DataTypes.TEXT });
const app = express();
app.use(express.urlencoded({ extended: false }));

app.post("/guestbook", async (req, res) => {
  const entry = Entry.build({ name: req.body.name });
  entry.message = req.body.message;
  await entry.save();
  res.sendStatus(201);
});

app.get("/guestbook", async (req, res) => {
  const { rows } = await Entry.findAndCountAll({ order: [["id", "DESC"]], limit: 50 });
  let page = "<h1>Guestbook</h1>";
  for (const row of rows) {
    page += `<p><b>${row.name}</b> ${row.message}</p>`;
  }
  res.send(page);
});

module.exports = app;

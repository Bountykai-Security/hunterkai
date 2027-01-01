const express = require("express");
const { DataTypes, Sequelize } = require("sequelize");

const sequelize = new Sequelize(process.env.DATABASE_URL);
const Member = sequelize.define("Member", { nickname: DataTypes.STRING, role: DataTypes.STRING });
const app = express();
app.use(express.json());

app.put("/members/:id", async (req, res) => {
  const member = await Member.findByPk(req.params.id);
  if (!member) {
    return res.status(404).end();
  }
  await member.update(req.body, { fields: ["nickname"] });
  res.json({ ok: true });
});

module.exports = app;

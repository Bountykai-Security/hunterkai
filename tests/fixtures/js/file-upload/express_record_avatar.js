const fs = require("fs/promises");
const path = require("path");
const express = require("express");
const { DataTypes, Sequelize } = require("sequelize");

const PUBLIC_DIR = path.join(__dirname, "public");
const sequelize = new Sequelize("sqlite::memory:");
const Member = sequelize.define("Member", { avatarFile: DataTypes.STRING });
const app = express();
app.use(express.json({ limit: "2mb" }));
app.use(express.static(PUBLIC_DIR));

app.put("/members/:id/avatar", async (req, res) => {
  const member = await Member.findByPk(req.params.id);
  if (!member) {
    return res.status(404).end();
  }
  const image = Buffer.from(req.body.image, "base64");
  await fs.writeFile(path.join(PUBLIC_DIR, "avatars", path.basename(req.body.fileName)), image);
  res.status(204).end();
});

module.exports = app;

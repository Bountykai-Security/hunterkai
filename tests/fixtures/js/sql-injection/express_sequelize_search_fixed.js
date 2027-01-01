const express = require("express");
const { QueryTypes, Sequelize } = require("sequelize");

const sequelize = new Sequelize(process.env.DATABASE_URL);
const router = express.Router();

router.get("/books/search", async (req, res) => {
  const title = req.query.title || "";
  const books = await sequelize.query("SELECT id, title FROM books WHERE title LIKE :pattern", { replacements: { pattern: `%${title}%` }, type: QueryTypes.SELECT });
  res.json(books);
});

module.exports = router;

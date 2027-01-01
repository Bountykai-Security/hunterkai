const repository = require("../repositories/products");

async function searchProducts(req, res) {
  const rows = await repository.findByName(req.query.name || "");
  res.json(rows);
}

module.exports = { searchProducts };

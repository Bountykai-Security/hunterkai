const sqlite3 = require("sqlite3");

const db = new sqlite3.Database("shop.db");

function findByName(name) {
  return new Promise((resolve, reject) => {
    db.all("SELECT id, name, price FROM products WHERE name LIKE ?", ["%" + name + "%"], (err, rows) => (err ? reject(err) : resolve(rows)));
  });
}

module.exports = { findByName };

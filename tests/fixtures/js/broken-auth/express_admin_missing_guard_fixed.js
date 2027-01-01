const express = require("express");

const router = express.Router();
const users = new Map([
  ["1", "owner@example.com"],
  ["2", "staff@example.com"],
]);

function requireAdmin(req, res, next) {
  if (!req.user || req.user.role !== "admin") {
    return res.status(403).end();
  }
  next();
}

router.get("/admin/users", requireAdmin, (req, res) => {
  res.json([...users.values()]);
});

router.delete("/admin/users/:id", requireAdmin, (req, res) => {
  users.delete(req.params.id);
  res.status(204).end();
});

module.exports = router;

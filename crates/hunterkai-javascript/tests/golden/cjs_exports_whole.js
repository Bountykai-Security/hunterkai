// module.exports of a single value, and exports inside a function (stores only).
const router = require("express").Router();
router.get("/", (req, res) => res.end());
module.exports = router;
function later() {
  module.exports.late = 1;
}

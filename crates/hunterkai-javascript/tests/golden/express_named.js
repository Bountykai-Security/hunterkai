// Named handlers, a router, middleware arrays and a controller object.
const router = require("express").Router();
const controller = {
  show(req, res) { res.render("show", { id: req.params.id }); },
  remove: async (req, res) => { await db.remove(req.params.id); res.sendStatus(204); },
};
function audit(req, res, next) { log(req.ip); next(); }
router.get("/items/:id", [audit, controller.show]);
router.delete("/items/:id", audit, controller.remove);
router.route("/items").get(controller.show).post(audit);
module.exports = router;

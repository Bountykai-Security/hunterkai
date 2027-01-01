const { execFile } = require("child_process");
const express = require("express");
const { backupPlan } = require("./lib/plan");

const router = express.Router();

router.post("/backups", (req, res) => {
  const plan = backupPlan(req.body.database);
  execFile(plan.tool, [plan.flags, plan.target], () => res.sendStatus(202));
});

module.exports = router;

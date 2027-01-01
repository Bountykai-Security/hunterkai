import { exec } from "child_process";
import express from "express";

// Sample: check that a host answers, for the gallery's network page.
const router = express.Router();

router.get("/ping", (req, res) => {
  exec("ping -c 1 " + req.query.host, (error, stdout) => {
    res.json({ output: stdout });
  });
});

export default router;

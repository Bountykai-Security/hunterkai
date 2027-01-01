import { exec } from "child_process";
import { Router } from "express";

const router = Router();

router.post("/status", (req, res) => {
  exec("systemctl status " + req.body.service, (error, stdout) => {
    res.json({ output: stdout });
  });
});

export default router;

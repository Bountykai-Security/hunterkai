const express = require("express");
const { execFile } = require("child_process");

const app = express();
app.use(express.json());

function runTool(argv, done) {
  execFile(argv[0], argv.slice(1), { timeout: 15000 }, (err) => done(!err));
}

app.post("/maintenance/check", (req, res) => {
  runTool(["/usr/local/bin/datacheck", "--check", req.body.path], (ok) => res.json({ ok }));
});

app.listen(8080);

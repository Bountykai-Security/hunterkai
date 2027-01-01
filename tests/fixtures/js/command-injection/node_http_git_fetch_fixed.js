const http = require("http");
const { execFileSync } = require("child_process");

const server = http.createServer((req, res) => {
  const url = new URL(req.url, "http://localhost");
  const branch = url.searchParams.get("branch") || "main";
  execFileSync("git", ["fetch", "origin", `refs/heads/${branch}`], { cwd: "/srv/repo", timeout: 60000 });
  res.writeHead(204);
  res.end();
});

server.listen(8080);

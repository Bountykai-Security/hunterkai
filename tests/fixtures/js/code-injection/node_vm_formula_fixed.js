const http = require("http");

http
  .createServer((req, res) => {
    const formula = new URL(req.url, "http://localhost").searchParams.get("formula") || "0";
    const total = formula.split("+").reduce((sum, part) => sum + Number(part), 0);
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ total: Number.isFinite(total) ? total : null }));
  })
  .listen(8081);
